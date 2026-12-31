#!/usr/bin/env python3
"""
APK verdict: one path in, one verdict out.

    python3 apk_verify.py app-release.apk
    python3 apk_verify.py app-release.apk --json

What it checks, and why each one has bitten this project before:

  identity      package, versionName, versionCode, min/target SDK. A build that
                silently serves an older APK is caught here.
  abi           which ABIs the APK carries, and which native libs are inside
                each one. An emulator run needs x86_64; a real phone needs
                arm64-v8a.
  signature     v2/v3 signing block, the signing certificate's SHA-256
                fingerprint, the content digests recomputed from the file, and
                (when openssl is present) the signature itself. A new build
                signed with a different key cannot install over the old one:
                compare the fingerprint with the previous build's.
  page size     every .so must be 16 KB aligned (ELF PT_LOAD p_align >= 16384)
                and stored at a 16 KB-aligned offset in the zip, or the app
                fails to load native code on Android 15+ devices with 16 KB
                pages.
  assets        the files the app opens at startup, and every file its Flutter
                asset manifest promises. A missing asset is a crash on launch,
                not a cosmetic problem.

Only the standard library is used. openssl is optional and only improves the
signature check. Nothing is uploaded and no network is touched.

Exit code 0 = PASS, 1 = FAIL, 2 = could not read the file.
"""
import fnmatch
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile

# --------------------------------------------------------------- constants ----
ANDROID_NS = "http://schemas.android.com/apk/res/android"

# Attribute resource ids we care about in a compiled AndroidManifest.xml.
ATTR_IDS = {
    0x0101021B: "versionCode",
    0x0101021C: "versionName",
    0x0101020C: "minSdkVersion",
    0x01010270: "targetSdkVersion",
    0x01010271: "maxSdkVersion",
    0x010102B2: "versionCodeMajor",
    0x01010576: "extractNativeLibs",
}

# Native libraries a working build of this app must ship, per ABI.
REQUIRED_LIBS = [
    ("libflutter.so", "Flutter engine", True),
    ("libapp.so", "Dart AOT code", True),
    ("libpython3.*.so", "Chaquopy Python runtime", True),
    ("libhev-socks5-tunnel.so", "SSH-over-hev tunnel core", False),
    ("libgojni.so", "Xray/V2Ray core", False),
    ("libwg-go.so", "WireGuard backend", False),
]

# Files the app opens on the way to a usable screen.
STARTUP_ASSETS = [
    ("assets/flutter_assets/FontManifest.json", True),
    ("assets/flutter_assets/assets/server.json", False),
    ("assets/chaquopy/build.json", True),
    ("assets/chaquopy/bootstrap.imy", True),
    ("assets/chaquopy/app.imy", True),
    ("assets/chaquopy/cacert.pem", True),
    ("assets/chaquopy/stdlib-common.imy", True),
]

SIG_ALGOS = {
    0x0101: ("RSASSA-PSS", "sha256", True),
    0x0102: ("RSASSA-PSS", "sha512", True),
    0x0103: ("RSASSA-PKCS1-v1_5", "sha256", False),
    0x0104: ("RSASSA-PKCS1-v1_5", "sha512", False),
    0x0201: ("ECDSA", "sha256", False),
    0x0202: ("ECDSA", "sha512", False),
    0x0301: ("DSA", "sha256", False),
}


# ------------------------------------------------------- AndroidManifest ----
class Axml:
    """Minimal compiled-XML reader: enough for package, version and SDK."""

    def __init__(self, data):
        self.data = data
        self.strings = []
        self.res_ids = []
        self.root = None
        self._parse()

    def _string(self, idx):
        if 0 <= idx < len(self.strings):
            return self.strings[idx]
        return None

    def _parse_string_pool(self, off):
        (_type, header_size, size) = struct.unpack_from("<HHI", self.data, off)
        count, _styles, flags, strings_start, _styles_start = struct.unpack_from("<IIIII", self.data, off + 8)
        utf8 = bool(flags & (1 << 8))
        offsets = struct.unpack_from("<%dI" % count, self.data, off + header_size)
        base = off + strings_start
        out = []
        for o in offsets:
            p = base + o
            if utf8:
                # utf16 length then utf8 length, each 1 or 2 bytes
                n = self.data[p]
                p += 2 if (n & 0x80) else 1
                n = self.data[p]
                if n & 0x80:
                    n = ((n & 0x7F) << 8) | self.data[p + 1]
                    p += 2
                else:
                    p += 1
                out.append(self.data[p:p + n].decode("utf-8", "replace"))
            else:
                n = struct.unpack_from("<H", self.data, p)[0]
                p += 2
                if n & 0x8000:
                    n = ((n & 0x7FFF) << 16) | struct.unpack_from("<H", self.data, p)[0]
                    p += 2
                out.append(self.data[p:p + n * 2].decode("utf-16-le", "replace"))
        return out, size

    def _parse(self):
        if struct.unpack_from("<H", self.data, 0)[0] != 0x0003:
            raise ValueError("not a compiled AndroidManifest.xml")
        off = struct.unpack_from("<H", self.data, 2)[0]
        total = struct.unpack_from("<I", self.data, 4)[0]
        depth = []
        while off < total:
            ctype, hsize, csize = struct.unpack_from("<HHI", self.data, off)
            if csize <= 0:
                break
            if ctype == 0x0001:  # string pool
                self.strings, _ = self._parse_string_pool(off)
            elif ctype == 0x0180:  # resource map
                n = (csize - hsize) // 4
                self.res_ids = list(struct.unpack_from("<%dI" % n, self.data, off + hsize))
            elif ctype == 0x0102:  # START_ELEMENT
                name_idx = struct.unpack_from("<I", self.data, off + 20)[0]
                attr_start, attr_size, attr_count = struct.unpack_from("<HHH", self.data, off + 24)
                attrs = {}
                for i in range(attr_count):
                    a = off + 16 + attr_start + i * attr_size
                    ns_i, name_i, raw_i = struct.unpack_from("<III", self.data, a)
                    _vsize, _res0, dtype, vdata = struct.unpack_from("<HBBI", self.data, a + 12)
                    rid = self.res_ids[name_i] if name_i < len(self.res_ids) else None
                    key = ATTR_IDS.get(rid) or self._string(name_i)
                    if dtype == 0x03:  # string
                        val = self._string(vdata)
                    elif dtype in (0x10, 0x11):  # int / hex
                        val = vdata
                    elif dtype == 0x12:  # boolean
                        val = bool(vdata)
                    elif dtype == 0x01:  # reference
                        val = "@0x%08x" % vdata
                    else:
                        val = vdata
                    if key:
                        attrs[key] = val
                el = {"name": self._string(name_idx), "attrs": attrs, "children": []}
                if depth:
                    depth[-1]["children"].append(el)
                elif self.root is None:
                    self.root = el
                depth.append(el)
            elif ctype == 0x0103:  # END_ELEMENT
                if depth:
                    depth.pop()
            off += csize

    def find(self, tag):
        out = []

        def walk(el):
            if el["name"] == tag:
                out.append(el)
            for c in el["children"]:
                walk(c)

        if self.root:
            walk(self.root)
        return out


# ------------------------------------------------------------ zip / apk ------
def read_apk(path):
    with open(path, "rb") as f:
        return f.read()


def zip_entries(z):
    out = {}
    for info in z.infolist():
        out[info.filename] = info
    return out


def abi_map(entries):
    abis = {}
    for name, info in entries.items():
        if name.startswith("lib/") and name.count("/") >= 2:
            parts = name.split("/")
            abis.setdefault(parts[1], {})[parts[2]] = info
    return abis


def elf_load_align(data):
    """Minimum p_align across PT_LOAD segments, or None if not an ELF."""
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return None
    cls = data[4]
    endian = "<" if data[5] == 1 else ">"
    try:
        if cls == 2:
            phoff = struct.unpack_from(endian + "Q", data, 0x20)[0]
            phentsize, phnum = struct.unpack_from(endian + "HH", data, 0x36)
            aligns = []
            for i in range(phnum):
                off = phoff + i * phentsize
                p_type = struct.unpack_from(endian + "I", data, off)[0]
                if p_type == 1:
                    aligns.append(struct.unpack_from(endian + "Q", data, off + 0x30)[0])
        else:
            phoff = struct.unpack_from(endian + "I", data, 0x1C)[0]
            phentsize, phnum = struct.unpack_from(endian + "HH", data, 0x2A)
            aligns = []
            for i in range(phnum):
                off = phoff + i * phentsize
                p_type = struct.unpack_from(endian + "I", data, off)[0]
                if p_type == 1:
                    aligns.append(struct.unpack_from(endian + "I", data, off + 0x1C)[0])
    except struct.error:
        return None
    return min(aligns) if aligns else None


# ------------------------------------------------------------ signature ------
def parse_signing_block(data):
    """Return (block_start, {id: value_bytes}) for the APK Signing Block."""
    magic = b"APK Sig Block 42"
    magic_off = data.rfind(magic)
    if magic_off < 0:
        return None, {}
    size2 = struct.unpack_from("<Q", data, magic_off - 8)[0]
    # layout: [uint64 size][pairs][uint64 size][16-byte magic]; the size counts
    # everything after the first size field, so the block starts size2 before
    # the trailing size field plus the magic.
    block_start = magic_off + 8 - size2
    if block_start < 0 or struct.unpack_from("<Q", data, block_start)[0] != size2:
        return None, {}
    pairs = {}
    p = block_start + 8
    end = magic_off - 8
    while p < end:
        plen = struct.unpack_from("<Q", data, p)[0]
        pid = struct.unpack_from("<I", data, p + 8)[0]
        pairs.setdefault(pid, data[p + 12:p + 8 + plen])
        p += 8 + plen
    return block_start, pairs


def lp(buf, off):
    """Read a uint32 length-prefixed slice. Returns (payload, next_offset)."""
    (n,) = struct.unpack_from("<I", buf, off)
    return buf[off + 4:off + 4 + n], off + 4 + n


def lp_seq(buf, off):
    """Read a length-prefixed sequence of length-prefixed items."""
    seq, off = lp(buf, off)
    items = []
    p = 0
    while p < len(seq):
        item, p = lp(seq, p)
        items.append(item)
    return items, off


def parse_v2(v2):
    signers, _ = lp_seq(v2, 0)
    out = []
    for signer in signers:
        signed_data, off = lp(signer, 0)
        signatures, off = lp_seq(signer, off)
        public_key, off = lp(signer, off)
        digests_raw, sd_off = lp_seq(signed_data, 0)
        certs, sd_off = lp_seq(signed_data, sd_off)
        digests = []
        for d in digests_raw:
            (algo,) = struct.unpack_from("<I", d, 0)
            digests.append((algo, d[8:]))
        sigs = []
        for s in signatures:
            (algo,) = struct.unpack_from("<I", s, 0)
            sigs.append((algo, s[8:]))
        out.append({"signed_data": signed_data, "digests": digests, "certs": certs,
                    "signatures": sigs, "public_key": public_key})
    return out


def chunked_digest(sections, algo="sha256"):
    """APK Signature Scheme v2 content digest.

    Every section is split into 1 MB chunks; each chunk hashes as
    0xa5 || uint32le(chunk length) || chunk. The final digest hashes
    0x5a || uint32le(total chunk count) || every chunk digest in order,
    across all sections. (apksig: computeOneMbChunkContentDigests)
    """
    chunk_digests = []
    for section in sections:
        for i in range(0, len(section), 1024 * 1024):
            chunk = section[i:i + 1024 * 1024]
            h = hashlib.new(algo)
            h.update(b"\xa5")
            h.update(struct.pack("<I", len(chunk)))
            h.update(chunk)
            chunk_digests.append(h.digest())
    top = hashlib.new(algo)
    top.update(b"\x5a")
    top.update(struct.pack("<I", len(chunk_digests)))
    for d in chunk_digests:
        top.update(d)
    return top.digest()


def content_sections(data, block_start):
    eocd = data.rfind(b"PK\x05\x06")
    if eocd < 0:
        raise ValueError("no end-of-central-directory record")
    (cd_size, cd_off) = struct.unpack_from("<II", data, eocd + 12)
    if cd_off + cd_size > eocd:
        # zip64: use the 64-bit record
        loc = data.rfind(b"PK\x06\x07")
        if loc >= 0:
            z64 = struct.unpack_from("<Q", data, loc + 8)[0]
            cd_size, cd_off = struct.unpack_from("<QQ", data, z64 + 40)
    comment_len = struct.unpack_from("<H", data, eocd + 20)[0]
    eocd_copy = bytearray(data[eocd:eocd + 22 + comment_len])
    struct.pack_into("<I", eocd_copy, 16, block_start)  # cd offset points at the block
    return [data[:block_start], data[cd_off:cd_off + cd_size], bytes(eocd_copy)]


def openssl_verify(cert_der, public_key, signed_data, signature, algo):
    if not shutil.which("openssl"):
        return None, "openssl not installed"
    name, digest, pss = SIG_ALGOS.get(algo, (None, None, False))
    if name is None:
        return None, "signature algorithm 0x%04x not supported here" % algo
    tmp = tempfile.mkdtemp(prefix="apkverify-")
    try:
        key_der = os.path.join(tmp, "key.der")
        sig_path = os.path.join(tmp, "sig.bin")
        data_path = os.path.join(tmp, "signed.bin")
        key_pem = os.path.join(tmp, "key.pem")
        open(key_der, "wb").write(public_key)
        open(sig_path, "wb").write(signature)
        open(data_path, "wb").write(signed_data)
        r = subprocess.run(["openssl", "pkey", "-pubin", "-inform", "DER", "-in", key_der,
                            "-out", key_pem], capture_output=True)
        if r.returncode != 0:
            return None, "openssl could not read the public key: %s" % r.stderr.decode()[:120]
        cmd = ["openssl", "dgst", "-" + digest, "-verify", key_pem,
               "-signature", sig_path, data_path]
        if pss:
            cmd[2:2] = ["-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:digest"]
        r = subprocess.run(cmd, capture_output=True)
        ok = r.returncode == 0 and b"Verified OK" in r.stdout
        return ok, (r.stdout + r.stderr).decode("utf-8", "replace").strip()[:160]
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def cert_info(der):
    """SHA-1/SHA-256 fingerprints, plus subject/dates if openssl can read it."""
    out = {"sha1": hashlib.sha1(der).hexdigest().upper(),
           "sha256": hashlib.sha256(der).hexdigest().upper(),
           "size": len(der)}
    if shutil.which("openssl"):
        tmp = tempfile.mkdtemp(prefix="apkverify-")
        try:
            p = os.path.join(tmp, "c.der")
            open(p, "wb").write(der)
            r = subprocess.run(["openssl", "x509", "-inform", "DER", "-in", p, "-noout",
                                "-subject", "-issuer", "-dates", "-nameopt", "RFC2253"],
                               capture_output=True)
            if r.returncode == 0:
                for line in r.stdout.decode("utf-8", "replace").splitlines():
                    if line.startswith("subject="):
                        out["subject"] = line[len("subject="):]
                    elif line.startswith("issuer="):
                        out["issuer"] = line[len("issuer="):]
                    elif line.startswith("notBefore="):
                        out["not_before"] = line[len("notBefore="):]
                    elif line.startswith("notAfter="):
                        out["not_after"] = line[len("notAfter="):]
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    return out


# ---------------------------------------------------------------- verdict ----
def check(path):
    """Run every check. Returns (result_dict, lines_to_print)."""
    res = {"apk": os.path.basename(path), "path": os.path.abspath(path),
           "bytes": os.path.getsize(path), "pass": [], "warn": [], "fail": []}

    def ok(msg):
        res["pass"].append(msg)

    def warn(msg):
        res["warn"].append(msg)

    def bad(msg):
        res["fail"].append(msg)

    data = read_apk(path)
    try:
        z = zipfile.ZipFile(path)
    except zipfile.BadZipFile:
        bad("not a zip/APK file")
        res["verdict"] = "FAIL"
        return res
    entries = zip_entries(z)

    # -- identity
    ident = {}
    try:
        man = Axml(z.read("AndroidManifest.xml"))
        a = man.root["attrs"] if man.root else {}
        sdk = {}
        for el in man.find("uses-sdk"):
            sdk = el["attrs"]
        ident = {
            "package": a.get("package"),
            "versionName": a.get("versionName"),
            "versionCode": a.get("versionCode"),
            "minSdk": sdk.get("minSdkVersion"),
            "targetSdk": sdk.get("targetSdkVersion"),
        }
        res["identity"] = ident
        if not ident.get("package"):
            bad("AndroidManifest.xml has no package name")
        else:
            ok("package %s, version %s (%s), minSdk %s, targetSdk %s" % (
                ident.get("package"), ident.get("versionName"), ident.get("versionCode"),
                ident.get("minSdk"), ident.get("targetSdk")))
        acts = man.find("activity")
        main = None
        for act in acts:
            for f in act["children"]:
                if f["name"] == "intent-filter" and any(
                        c["attrs"].get("name") == "android.intent.action.MAIN" for c in f["children"]):
                    main = act["attrs"].get("name")
        if main:
            res["main_activity"] = main
            ok("launcher activity %s" % main)
        else:
            warn("no MAIN/LAUNCHER activity found: the app may not appear in the launcher")
    except Exception as e:
        bad("could not read AndroidManifest.xml: %s: %s" % (type(e).__name__, e))

    # -- ABIs and native libs
    abis = abi_map(entries)
    res["abis"] = sorted(abis)
    if not abis:
        bad("no lib/<abi>/ directory: this APK has no native code")
    else:
        ok("ABIs: %s" % ", ".join("%s (%d libs)" % (a, len(abis[a])) for a in sorted(abis)))
        if "arm64-v8a" not in abis:
            bad("no arm64-v8a: cannot install on 64-bit phones, which is every phone this app targets")
        missing = {}
        for abi in sorted(abis):
            for pattern, what, required in REQUIRED_LIBS:
                hit = any(fnmatch.fnmatch(n, pattern) for n in abis[abi])
                if not hit and required:
                    missing.setdefault(abi, []).append("%s (%s)" % (pattern, what))
        if missing:
            for abi, items in missing.items():
                bad("missing native libs in %s: %s" % (abi, ", ".join(items)))
        else:
            ok("every required native lib present in every ABI")

    # -- signature
    block_start, pairs = parse_signing_block(data)
    if block_start is None:
        bad("no APK Signing Block: v2/v3 signature missing (a debug or unsigned APK)")
    else:
        names = {0x7109871A: "v2", 0xF05368C0: "v3", 0x1B93AD61: "v3.1"}
        present = [names[p] for p in pairs if p in names]
        res["signature_schemes"] = present
        if "v2" not in present:
            warn("no v2 signature (schemes present: %s)" % (", ".join(present) or "none"))
        v2 = pairs.get(0x7109871A)
        if v2:
            try:
                signers = parse_v2(v2)
                s = signers[0]
                cert = cert_info(s["certs"][0]) if s["certs"] else {}
                res["cert"] = cert
                ok("signed v2, %d certificate(s) in the block" % len(s["certs"]))
                if cert:
                    res["cert"]["sha256_colons"] = ":".join(
                        cert["sha256"][i:i + 2] for i in range(0, len(cert["sha256"]), 2))
                    ok("certificate valid %s to %s" % (cert.get("not_before", "?"),
                                                       cert.get("not_after", "?")))
                # content digests
                sections = content_sections(data, block_start)
                want = dict((algo, dig) for algo, dig in s["digests"])
                matched = False
                for algo, dig in s["digests"]:
                    algo_name, digest_name, _pss = SIG_ALGOS.get(algo, (None, None, None))
                    if digest_name is None:
                        continue
                    if chunked_digest(sections, digest_name) == dig:
                        matched = True
                        ok("content digests match the file (%s)" % digest_name)
                        break
                if not matched:
                    bad("content digest mismatch: the file was modified after signing")
                # signature over signed data
                verified = None
                for algo, sig in s["signatures"]:
                    verified, msg = openssl_verify(s["certs"][0], s["public_key"],
                                                   s["signed_data"], sig, algo)
                    if verified is not None:
                        res["signature_verified"] = verified
                        res["signature_message"] = msg
                        break
                if verified is True:
                    ok("signature verifies against the certificate")
                elif verified is False:
                    bad("signature does not verify: %s" % res.get("signature_message"))
                else:
                    warn("signature not independently verified (%s)" % (res.get("signature_message") or "no supported algorithm"))
            except Exception as e:
                bad("could not parse the v2 signature block: %s: %s" % (type(e).__name__, e))

    # -- 16 KB page alignment
    align_report = {}
    bad_elf, bad_zip, warn_elf = [], [], []
    for abi, libs in abis.items():
        for name, info in libs.items():
            if not name.endswith(".so"):
                continue
            try:
                blob = z.read(info.filename)
            except Exception:
                continue
            pa = elf_load_align(blob)
            off_align = info.header_offset  # data offset = header + 30 + len(name) + len(extra)
            # recompute the real data offset from the local header
            lh = data[info.header_offset:info.header_offset + 30]
            if len(lh) == 30:
                name_len, extra_len = struct.unpack_from("<HH", lh, 26)
                off_align = info.header_offset + 30 + name_len + extra_len
            align_report.setdefault(abi, {})[name] = {
                "elf_ptload_align": pa,
                "zip_offset_mod_16384": off_align % 16384,
            }
            if pa is not None and pa < 16384:
                (bad_elf if abi in ("arm64-v8a", "x86_64") else warn_elf).append(
                    "%s/%s (p_align %d)" % (abi, name, pa))
            if off_align % 16384 != 0:
                bad_zip.append("%s/%s (offset %% 16384 = %d)" % (abi, name, off_align % 16384))
    res["alignment"] = align_report
    if bad_elf:
        bad("not 16 KB page aligned (ELF p_align < 16384): %s" % ", ".join(bad_elf))
    elif align_report:
        ok("every native lib is 16 KB ELF-aligned")
    if warn_elf:
        warn("32-bit libs are not 16 KB page aligned (only matters if a 16 KB device runs 32-bit code): %s"
             % ", ".join(warn_elf))
    if bad_zip:
        warn("libs not stored at 16 KB-aligned zip offsets: %s" % ", ".join(bad_zip))
    elif align_report:
        ok("every native lib sits at a 16 KB-aligned zip offset")

    # -- assets
    for name, required in STARTUP_ASSETS:
        if name in entries:
            ok("startup asset present: %s" % name)
        elif required:
            bad("startup asset missing: %s" % name)
        else:
            warn("startup asset missing: %s (the app may fetch it instead)" % name)
    for abi in sorted(abis):
        for suffix in ("stdlib-%s.imy", "requirements-%s.imy"):
            n = "assets/chaquopy/" + suffix % abi
            if n in entries:
                ok("Chaquopy %s present" % (suffix % abi))
            else:
                warn("Chaquopy %s missing for %s" % (suffix, abi))

    manifest_names = [n for n in entries if n.startswith("assets/flutter_assets/AssetManifest")]
    if manifest_names:
        name = sorted(manifest_names)[0]
        res["asset_manifest"] = name
        if name.endswith(".json"):
            try:
                listed = json.loads(z.read(name).decode("utf-8"))
                missing = []
                for rel in listed:
                    full = "assets/flutter_assets/" + rel
                    if full not in entries and rel not in entries:
                        missing.append(rel)
                if missing:
                    bad("Flutter asset manifest lists %d file(s) not in the APK: %s"
                        % (len(missing), ", ".join(missing[:6])))
                else:
                    ok("every file in the Flutter asset manifest is inside the APK")
            except Exception as e:
                warn("could not read %s: %s" % (name, type(e).__name__))
        else:
            ok("Flutter asset manifest is binary (%s); presence checked only" % name)
    else:
        warn("no Flutter asset manifest found")

    # -- geo data (removed on purpose in Dec 2026; a config that still names
    #    these files is a runtime failure in Xray)
    geo = [n for n in entries if "geoip" in n.lower() or "geosite" in n.lower()]
    res["geo_files"] = geo
    if geo:
        warn("geo data still bundled: %s" % ", ".join(geo))
    else:
        ok("no geoip/geosite files bundled (Xray config must not reference them)")

    res["verdict"] = "FAIL" if res["fail"] else ("WARN" if res["warn"] else "PASS")
    return res


def print_report(res):
    print("APK      %s  (%.1f MB)" % (res.get("apk"), res.get("bytes", 0) / 1e6))
    if "identity" in res:
        i = res["identity"]
        print("         %s  %s (%s)  minSdk %s  targetSdk %s" % (
            i.get("package"), i.get("versionName"), i.get("versionCode"),
            i.get("minSdk"), i.get("targetSdk")))
    print("ABIs     %s" % (", ".join(res.get("abis") or ["none"])))
    cert = res.get("cert") or {}
    if cert:
        print("CERT     SHA-256 %s" % cert.get("sha256_colons", cert.get("sha256")))
        if cert.get("subject"):
            print("         subject %s" % cert["subject"])
    print()
    for line in res["pass"]:
        print("  ok    %s" % line)
    for line in res["warn"]:
        print("  WARN  %s" % line)
    for line in res["fail"]:
        print("  FAIL  %s" % line)
    print("\nVERDICT  %s" % res.get("verdict", "FAIL"))


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    as_json = "--json" in sys.argv[1:]
    if not args:
        print(__doc__.strip())
        return 2
    path = args[0]
    if not os.path.exists(path):
        print("no such file: %s" % path)
        return 2
    try:
        res = check(path)
    except Exception as e:
        res = {"apk": os.path.basename(path), "bytes": os.path.getsize(path),
               "pass": [], "warn": [], "fail": ["could not read the APK: %s: %s" % (type(e).__name__, e)],
               "verdict": "FAIL"}
    if as_json:
        print(json.dumps(res, indent=2, default=str))
    else:
        print_report(res)
    return 0 if res.get("verdict") in ("PASS", "WARN") else 1


if __name__ == "__main__":
    sys.exit(main())

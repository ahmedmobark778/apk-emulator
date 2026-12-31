#!/usr/bin/env bash
# Runs inside reactivecircus/android-emulator-runner, with adb connected to a
# booted emulator. Installs the real shipped APK, launches it, drives it through
# a list of steps, and keeps a screenshot, the focused window and the logcat of
# every step. Nothing here is specific to one build: the APK and the step list
# are inputs.
#
# Steps come from $STEPS_JSON (a file, one JSON array). Each element is one of:
#   {"do":"wait","ms":8000}
#   {"do":"shot","name":"03-login"}
#   {"do":"tap","x":540,"y":1200}
#   {"do":"swipe","x1":540,"y1":1600,"x2":540,"y2":600,"ms":300}
#   {"do":"text","value":"hello"}
#   {"do":"key","value":4}                 # keyevent (4 = back)
#   {"do":"dump","name":"after-tap"}       # uiautomator XML, when it works
#   {"do":"shell","value":"am start ..."}  # any adb shell command
# Exit 0 = the app installed, opened and was still alive at the end.
set -uo pipefail

APK="${APK_PATH:-apk/app.apk}"
PKG="${APP_PACKAGE:-}"
ACT="${APP_ACTIVITY:-}"
OUT="${ARTIFACT_DIR:-artifacts}"
STEPS="${STEPS_JSON:-}"
SETTLE="${WAIT_SECONDS:-20}"
mkdir -p "$OUT/screens"

say() { echo "[drive] $*"; }
fail() { echo "::error title=Emulator run failed::$*"; }

if [ -z "$PKG" ]; then
  fail "no package name: apk_verify.py could not read AndroidManifest.xml"
  exit 1
fi
case "$ACT" in
  .*) ACT="${PKG}${ACT}" ;;
  "") ACT="$(adb shell cmd package resolve-activity --brief "$PKG" | tail -n 1 | tr -d '\r')" ;;
esac

adb wait-for-device
say "waiting for boot"
for i in $(seq 1 120); do
  [ "$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = "1" ] && break
  sleep 2
done
adb shell settings put global window_animation_scale 0 >/dev/null 2>&1 || true
adb shell settings put global transition_animation_scale 0 >/dev/null 2>&1 || true
adb shell settings put global animator_duration_scale 0 >/dev/null 2>&1 || true
adb shell input keyevent 82 >/dev/null 2>&1 || true
adb shell svc power stayon true >/dev/null 2>&1 || true
adb shell wm dismiss-keyguard >/dev/null 2>&1 || true
if [ -n "${RESOLUTION:-}" ]; then adb shell wm size "$RESOLUTION" >/dev/null 2>&1 || true; fi
if [ -n "${DENSITY:-}" ]; then adb shell wm density "$DENSITY" >/dev/null 2>&1 || true; fi

{
  echo "sdk: $(adb shell getprop ro.build.version.sdk | tr -d '\r')"
  echo "abilist: $(adb shell getprop ro.product.cpu.abilist | tr -d '\r')"
  echo "native_bridge: $(adb shell getprop ro.dalvik.vm.native.bridge | tr -d '\r')"
  echo "abi: $(adb shell getprop ro.product.cpu.abi | tr -d '\r')"
  echo "model: $(adb shell getprop ro.product.model | tr -d '\r')"
  echo "screen: $(adb shell wm size | tr -d '\r' | tr '\n' ' ') density $(adb shell wm density | tr -d '\r' | tr '\n' ' ')"
} | tee "$OUT/device.txt"

shot() {
  local name="$1"
  adb exec-out screencap -p > "$OUT/screens/${name}.png" 2>/dev/null || true
  adb shell dumpsys window 2>/dev/null | grep -E 'mCurrentFocus|mFocusedApp' | head -2 > "$OUT/screens/${name}.focus.txt" || true
  adb shell dumpsys activity activities 2>/dev/null | grep -E 'ResumedActivity' | head -2 >> "$OUT/screens/${name}.focus.txt" || true
  say "shot ${name}: $(tr -d '\r' < "$OUT/screens/${name}.focus.txt" | head -1)"
}

dump() {
  local name="$1"
  timeout 25 adb shell uiautomator dump /sdcard/ui.xml >/dev/null 2>&1
  adb pull /sdcard/ui.xml "$OUT/screens/${name}.ui.xml" >/dev/null 2>&1 || true
}

adb logcat -c || true

say "installing $APK on sdk $(adb shell getprop ro.build.version.sdk | tr -d '\r')"
if ! adb install -r -g "$APK" > "$OUT/install.txt" 2>&1; then
  cat "$OUT/install.txt"
  shot "00-install-failed"
  if grep -q "INSTALL_FAILED_NO_MATCHING_ABIS" "$OUT/install.txt"; then
    fail "INSTALL_FAILED_NO_MATCHING_ABIS: no ARM translation on this image (abilist above)"
  else
    fail "adb install failed (see install.txt)"
  fi
  exit 1
fi
tail -n 3 "$OUT/install.txt"
shot "00-installed"

say "launching $PKG/$ACT"
adb shell am start -W -n "$PKG/$ACT" > "$OUT/launch.txt" 2>&1 || true
cat "$OUT/launch.txt"
if grep -q "Error:" "$OUT/launch.txt"; then
  fail "the activity would not start: $(grep 'Error:' "$OUT/launch.txt" | head -1)"
  exit 1
fi

say "settling ${SETTLE}s"
sleep "$SETTLE"
shot "01-first-screen"

if { [ -z "$STEPS" ] || [ ! -f "$STEPS" ]; } && [ -f steps/default.json ]; then
  STEPS=steps/default.json
  say "using the default step list in the repo"
fi
if [ -n "$STEPS" ] && [ -f "$STEPS" ]; then
  say "step list: $(jq -c '[.[] | .do] ' "$STEPS")"
  n="$(jq 'length' "$STEPS")"
  say "driving ${n} steps from $STEPS"
  for i in $(seq 0 $((n - 1))); do
    op="$(jq -r ".[$i].do" "$STEPS")"
    case "$op" in
      wait)  sleep "$(jq -r ".[$i].ms // 2000" "$STEPS" | awk '{print $1/1000}')" ;;
      shot)  shot "$(jq -r ".[$i].name // \"step-$i\"" "$STEPS")" ;;
      dump)  dump "$(jq -r ".[$i].name // \"step-$i\"" "$STEPS")" ;;
      tap)   adb shell input tap "$(jq -r ".[$i].x" "$STEPS")" "$(jq -r ".[$i].y" "$STEPS")" ;;
      swipe) adb shell input swipe "$(jq -r ".[$i].x1" "$STEPS")" "$(jq -r ".[$i].y1" "$STEPS")" \
                 "$(jq -r ".[$i].x2" "$STEPS")" "$(jq -r ".[$i].y2" "$STEPS")" \
                 "$(jq -r ".[$i].ms // 300" "$STEPS")" ;;
      text)  adb shell input text "$(jq -r ".[$i].value" "$STEPS" | sed 's/ /%s/g')" ;;
      key)   adb shell input keyevent "$(jq -r ".[$i].value" "$STEPS")" ;;
      shell) adb shell "$(jq -r ".[$i].value" "$STEPS")" ;;
      *)     say "unknown step: $op" ;;
    esac
  done
else
  say "no steps given; two shots only"
  sleep 15
  shot "02-after-35s"
fi

sleep 3
shot "99-final"
dump "99-final"
adb logcat -d > "$OUT/logcat.txt" 2>&1 || true
adb logcat -d -s flutter:V ActivityManager:I AndroidRuntime:E > "$OUT/logcat-app.txt" 2>&1 || true
adb shell dumpsys activity activities > "$OUT/activities.txt" 2>&1 || true
adb shell pidof "$PKG" | tr -d '\r' > "$OUT/pid.txt" || true
PID="$(cat "$OUT/pid.txt" 2>/dev/null)"

CRASHES="$(grep -c "FATAL EXCEPTION" "$OUT/logcat.txt" 2>/dev/null || true)"
ANRS="$(grep -c "ANR in $PKG" "$OUT/logcat.txt" 2>/dev/null || true)"
say "pid=${PID:-<none>} fatal=${CRASHES:-0} anr=${ANRS:-0}"
grep -A 25 "FATAL EXCEPTION" "$OUT/logcat.txt" 2>/dev/null | head -40 || true

{
  echo "### Emulator run"
  echo ""
  echo "- sdk: $(grep '^sdk:' "$OUT/device.txt" | cut -d' ' -f2)"
  echo "- abilist: $(grep '^abilist:' "$OUT/device.txt" | cut -d' ' -f2)"
  echo "- screenshots: $(ls "$OUT/screens"/*.png 2>/dev/null | wc -l)"
  echo "- pid at end: ${PID:-none}"
  echo "- FATAL EXCEPTION: ${CRASHES:-0}, ANR: ${ANRS:-0}"
} >> "${GITHUB_STEP_SUMMARY:-/dev/null}"

if [ "${CRASHES:-0}" -gt 0 ]; then
  fail "the app crashed (FATAL EXCEPTION in logcat.txt)"
  exit 1
fi
if [ -z "$PID" ]; then
  fail "the app process is gone at the end; see logcat.txt and the last screenshot"
  exit 1
fi
say "done"
exit 0

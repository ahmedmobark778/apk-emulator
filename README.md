# apk-emulator

Run a real APK on a GitHub-hosted Android emulator: install it, launch it, walk
it through a list of steps, and keep a screenshot, the focused window and the
logcat of every step. No phone, nothing to install locally, nothing secret in
this repository.

## Why public

GitHub-hosted runners are free and unmetered in public repositories, including
the arm64 ones. In a private repository the same jobs spend the account's
monthly minutes, and once those are gone GitHub refuses to start the job with
"recent account payments have failed or your spending limit needs to be
increased". This repo holds no app code, key or server address: it downloads a
public APK from a URL you pass in and runs it.

## Run it

Actions -> **apk-emulator** -> Run workflow, with:

| input | meaning |
|---|---|
| `apk_url` | direct download URL of the APK |
| `build` | label for the build; also compared with the APK's versionCode |
| `steps_json` | optional JSON array of steps to drive the app (below) |
| `settle_seconds` | how long to wait after launch before the first screenshot |

Or from a terminal: `GH_TOKEN=... ci/trigger.sh <build> <apk_url> steps.json`,
which dispatches the run, waits for it, and unpacks every artifact into
`artifacts-<build>/`.

## How an ARM-only APK runs on an x86_64 runner

Android 11+ (API 30+) **Google APIs** x86_64 system images translate ARM
instructions to x86 inside the app's own process (Android Developers blog, *Run
ARM apps on the Android Emulator*, 26 March 2020). The rest of the system stays
native and KVM-accelerated, so the boot is fast and only the app's ARM libraries
are translated. The `arm64` job runs the same APK natively on an arm64 runner
with an `arm64-v8a` image.

## Steps

`ci/drive.sh` reads a JSON array; each element is one action:

```json
[
  {"do": "wait",  "ms": 8000},
  {"do": "shot",  "name": "02-login"},
  {"do": "tap",   "x": 540, "y": 1200},
  {"do": "swipe", "x1": 540, "y1": 1600, "x2": 540, "y2": 600, "ms": 300},
  {"do": "text",  "value": "hello"},
  {"do": "key",   "value": 4},
  {"do": "dump",  "name": "after-tap"},
  {"do": "shell", "value": "pm list packages"}
]
```

Every step is kept: `artifacts/screens/<name>.png`, the focused window in
`<name>.focus.txt`, and a uiautomator XML dump when the app exposes one. The job
also keeps `logcat.txt`, `logcat-app.txt`, `install.txt`, `launch.txt`,
`device.txt` (SDK, ABI list, native bridge) and `activities.txt`, and fails on a
`FATAL EXCEPTION` or if the app's process is gone at the end.

## What it cannot tell you

An emulator has no SIM and a NAT'd network, so it says nothing about a real
carrier path, tunnel stability or battery. It says whether the app installs,
opens, renders its screens and stays alive, which is what a bad build breaks
first.

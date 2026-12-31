#!/usr/bin/env bash
# One command: run the emulator workflow on a build and bring the screenshots
# and logs back here.
#
#   GH_TOKEN=... ci/trigger.sh 100401
#   GH_TOKEN=... ci/trigger.sh 100401 "" steps.json
#
# Args: [build] [apk_url] [steps_json_file]
# Env:  GH_TOKEN (required), REPO (default ahmedmobark778/shadow-tools),
#       BRANCH (default main), OUTDIR (default artifacts-<build>)
#
# Downloads every artifact into $OUTDIR/<job>/ and prints where they are.
set -euo pipefail
REPO="${REPO:-ahmedmobark778/shadow-tools}"
BRANCH="${BRANCH:-main}"
WF="apk-emulator.yml"
BUILD="${1:-}"
APK_URL="${2:-}"
STEPS_FILE="${3:-}"
OUTDIR="${OUTDIR:-artifacts-${BUILD:-latest}}"
: "${GH_TOKEN:?set GH_TOKEN to a token that can run workflows on $REPO}"
API="https://api.github.com"
auth=(-H "Authorization: Bearer $GH_TOKEN" -H "Accept: application/vnd.github+json" -H "X-GitHub-Api-Version: 2022-11-28")

steps=""
if [ -n "$STEPS_FILE" ]; then steps="$(jq -c . "$STEPS_FILE")"; fi
apk_url="${APK_URL:-https://github.com/ahmedmobark778/shadow-downloads/releases/download/latest/shadow-tunnel.apk}"

before="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
body="$(jq -nc --arg b "$BUILD" --arg u "$apk_url" --arg s "$steps" \
  '{ref: env.BRANCH, inputs: ({build: $b, apk_url: $u} + (if $s == "" then {} else {steps_json: $s} end))}' BRANCH="$BRANCH")"

echo "dispatching $WF on $REPO@$BRANCH (build=${BUILD:-latest})"
curl -sS -X POST "${auth[@]}" "$API/repos/$REPO/actions/workflows/$WF/dispatches" -d "$body" -o /dev/null -w 'dispatch http %{http_code}\n'

run_id=""
for i in $(seq 1 30); do
  sleep 5
  run_id="$(curl -sS "${auth[@]}" "$API/repos/$REPO/actions/workflows/$WF/runs?event=workflow_dispatch&branch=$BRANCH&per_page=5" \
    | jq -r --arg before "$before" '[.workflow_runs[] | select(.created_at >= ($before | sub("Z$";"")) + "Z")] | sort_by(.created_at) | last | .id // empty')"
  [ -n "$run_id" ] && break
done
if [ -z "$run_id" ]; then echo "no run appeared; check Actions on GitHub"; exit 1; fi
echo "run $run_id  https://github.com/$REPO/actions/runs/$run_id"

for i in $(seq 1 180); do
  status="$(curl -sS "${auth[@]}" "$API/repos/$REPO/actions/runs/$run_id" | jq -r '.status')"
  [ "$status" = "completed" ] && break
  sleep 20
done
curl -sS "${auth[@]}" "$API/repos/$REPO/actions/runs/$run_id" \
  | jq -r '"run: \(.status) \(.conclusion)\n" + ([.jobs[]?] | map("  \(.name): \(.conclusion)") | join("\n"))' 2>/dev/null || true
curl -sS "${auth[@]}" "$API/repos/$REPO/actions/runs/$run_id/jobs" \
  | jq -r '.jobs[] | "  \(.name): \(.status)/\(.conclusion)"'

mkdir -p "$OUTDIR"
for art in $(curl -sS "${auth[@]}" "$API/repos/$REPO/actions/runs/$run_id/artifacts" | jq -r '.artifacts[].id'); do
  name="$(curl -sS "${auth[@]}" "$API/repos/$REPO/actions/runs/$run_id/artifacts" | jq -r --argjson id "$art" '.artifacts[] | select(.id == $id) | .name')"
  echo "downloading $name"
  curl -sSL "${auth[@]}" "$API/repos/$REPO/actions/artifacts/$art/zip" -o "$OUTDIR/$name.zip"
  mkdir -p "$OUTDIR/$name" && unzip -oq "$OUTDIR/$name.zip" -d "$OUTDIR/$name" && rm "$OUTDIR/$name.zip"
done
echo "evidence in $OUTDIR"
find "$OUTDIR" -name '*.png' | sort | head -40

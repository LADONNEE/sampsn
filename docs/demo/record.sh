#!/usr/bin/env bash
# Builds the SAMPSN demo video from a real run: docs/demo/sampsn-demo.mp4 (+ poster and capture).
#   docs/demo/record.sh
# Needs what examples/o2c-demo/run.sh needs, plus ffmpeg and Playwright for Node (chromium).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
CAP="$HERE/capture"
"$ROOT/examples/o2c-demo/run.sh" --capture "$CAP"
TMP="$(mktemp -d)"
node "$HERE/record.cjs" "$CAP" "$TMP/demo.webm"
# Drop the page load at the start; H.264 + faststart plays everywhere (LinkedIn, browsers, Slides).
ffmpeg -y -v error -ss 0.4 -i "$TMP/demo.webm" -c:v libx264 -preset slow -crf 23 -pix_fmt yuv420p \
  -movflags +faststart -r 30 "$HERE/sampsn-demo.mp4"
ffmpeg -y -v error -ss 31 -i "$TMP/demo.webm" -frames:v 1 "$HERE/sampsn-demo-poster.png"
echo "wrote $HERE/sampsn-demo.mp4 ($(du -h "$HERE/sampsn-demo.mp4" | cut -f1))"
# Copy into the landing page (SAMPSN_SITE_DIR, default ../sampsn-site/public) when it is checked out.
SITE=${SAMPSN_SITE_DIR:-$(cd "$ROOT/.." && pwd)/sampsn-site/public}
if [ -d "$SITE" ]; then mkdir -p "$SITE/assets" && cp "$HERE/sampsn-demo.mp4" "$HERE/sampsn-demo-poster.png" "$SITE/assets/"; fi

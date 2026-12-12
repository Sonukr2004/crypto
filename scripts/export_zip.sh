#!/usr/bin/env bash
# Build a clean, portable zip of the SecureVault project.
#
# Usage:  ./scripts/export_zip.sh [output.zip]
#
# Excludes the virtualenv, databases, caches, sample output and any local data,
# so the archive can be opened directly in VS Code, PyCharm, Cursor, etc.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

OUT="${1:-dist/securevault-$(date +%Y%m%d).zip}"
mkdir -p "$(dirname "$OUT")"
OUT_ABS="$(cd "$(dirname "$OUT")" && pwd)/$(basename "$OUT")"

# Remove stale archive so `zip -r` does not append into an old one.
rm -f "$OUT_ABS"

zip -r "$OUT_ABS" . \
  -x ".venv/*" \
  -x "venv/*" \
  -x "data/*" \
  -x ".demo-data/*" \
  -x "dist/*" \
  -x "**/__pycache__/*" \
  -x "**/*.pyc" \
  -x "*.egg-info/*" \
  -x ".pytest_cache/*" \
  -x ".git/*" \
  -x ".DS_Store" \
  -x "sample-notes.txt" \
  -x "demo-secret.txt" \
  -x "*.db" \
  -x "*.sqlite*" \
  -x "securevault-*.zip" >/dev/null

echo "✓ exported project → $OUT_ABS"
echo "  size: $(du -h "$OUT_ABS" | cut -f1)"
echo "  open it in any editor: unzip \"$OUT_ABS\" -d securevault"

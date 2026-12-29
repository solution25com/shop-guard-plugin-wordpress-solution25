#!/usr/bin/env bash
#
# Builds the release zip from this source tree:
#
#   dist/guard25.zip  the WordPress.org plugin (folder guard25/): everything
#                     except what .distignore lists.
#
# Usage: bin/build.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST="$ROOT/dist"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

for tool in rsync zip; do
	command -v "$tool" >/dev/null || { echo "build.sh: $tool is missing" >&2; exit 1; }
done
[ -f "$ROOT/guard25.php" ] || { echo "build.sh: run it from the guard25 source tree" >&2; exit 1; }

rm -rf "$DIST"
mkdir -p "$DIST" "$STAGE/guard25"

rsync -a --exclude-from="$ROOT/.distignore" "$ROOT/" "$STAGE/guard25/"

# Paid checks run on guard25 cloud: the plugin must not ship malware signatures or a local leaked-password source.
if grep -rEn "class\s+Signatures\b|api\.pwnedpasswords\.com" "$STAGE/guard25" >/dev/null; then
	echo "build.sh: guard25.zip contains code that belongs on guard25 cloud:" >&2
	grep -rEn "class\s+Signatures\b|api\.pwnedpasswords\.com" "$STAGE/guard25" >&2
	exit 1
fi

( cd "$STAGE" && zip -rqX "$DIST/guard25.zip" guard25 )

files="$(zipinfo -1 "$DIST/guard25.zip" | grep -vc '/$')"
size="$(wc -c < "$DIST/guard25.zip" | tr -d ' ')"
echo "guard25.zip: $files files, $size bytes"

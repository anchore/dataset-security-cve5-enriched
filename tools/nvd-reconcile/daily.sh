#!/usr/bin/env bash
# One command for the day: refresh data, watch NVD, write the report, make the fix branch, open the cards.
#
#   bash <this folder>/daily.sh
#
# Run it from a copy outside the enriched checkout: it switches branches there.
# Stops before touching anything if the enriched checkout has uncommitted changes.
set -euo pipefail

T="$(cd "$(dirname "$0")" && pwd)"
TMP="$HOME/workspace/vulnerability-data-tools/nvd/.tmp"
ENRICHED="$HOME/workspace/dataset-security-cve5-enriched"
CODE="/Applications/Visual Studio Code.app/Contents/Resources/app/bin/code"
DAY="$(date +%m-%d-%Y)"
REPORT="$T/reports/reconcile-$(date +%Y-%m-%d).toml"

cd "$ENRICHED"

# 0. Don't switch branches over someone's work.
if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
  echo "enriched has uncommitted changes on $(git branch --show-current); commit or stash them first:"
  git status --short --untracked-files=no
  exit 1
fi

# 1. Fresh data. Download to a temp file so a failed download can't leave a broken db.
echo "== refreshing NVD data"
crane export ghcr.io/anchore/grype-db/data/nvd:latest - | tar -Oxf - nvd/input/nvd-input.db > "$TMP/nvd-input.db.new"
rm -f "$TMP/nvd-input.db-shm" "$TMP/nvd-input.db-wal"  # leftovers from the old db
mv "$TMP/nvd-input.db.new" "$TMP/nvd-input.db"
for repo in nvd-data-overrides cvelist-v5 github-advisory-database; do
  git -C "$TMP/$repo" pull -q
done
git -C "$HOME/workspace/vulnerability-data-tools/nvd/cve-data-enrichment" pull -q  # our TOMLs as CVE5, for bringing curation in
git fetch -q origin

# 2. Watch: snapshot "ours" and "NVD now" on a review branch.
echo "== watching"
git switch -q -c "nvd-changes/$DAY" origin/main
python3 "$T/nvd_digests.py"

if [ "$(git rev-list --count origin/main..HEAD)" -lt 2 ]; then
  echo "NVD changed nothing we care about today."
  git switch -q - && git branch -q -D "nvd-changes/$DAY"
  exit 0
fi

# 3. Report.
echo "== writing $REPORT"
python3 "$T/reconcile_view.py" "$(git rev-parse --short HEAD~1)" "$(git rev-parse --short HEAD)" > "$REPORT"
head -3 "$REPORT"

# 4. Fix branch, where the cards' edits land.
git switch -q -c "nvd-fixes/$DAY" origin/main
echo "== on $(git branch --show-current); opening the cards"

# 5. Open the report as cards.
"$CODE" "$REPORT"

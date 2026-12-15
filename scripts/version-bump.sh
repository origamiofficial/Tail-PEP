#!/usr/bin/env bash
# version-bump.sh - versioning exactly as aiub-notice-checker.
# X.Y.Z: X unbounded, Y and Z single digits 0..9.
# No release in last 24h: Y+1, Z=0 (Y rollover increments X).
# Release within 24h: Z+1 (Z/Y rollover cascades).
# Usage: version-bump.sh [--apply|--self-test|--test]
set -euo pipefail
CARGO_TOML="${CARGO_TOML:-Cargo.toml}"
calc_next_version() {
  local maj=$1 min=$2 pat=$3 hotfix=$4
  if [[ "$hotfix" == "true" ]]; then
    pat=$((pat + 1))
    if [[ $pat -gt 9 ]]; then pat=0; min=$((min + 1)); fi
    if [[ $min -gt 9 ]]; then min=0; maj=$((maj + 1)); fi
  else
    min=$((min + 1)); pat=0
    if [[ $min -gt 9 ]]; then min=0; maj=$((maj + 1)); fi
  fi
  echo "${maj}.${min}.${pat}"
}
if [[ "${1:-}" == "--self-test" || "${1:-}" == "--test" ]]; then
  run_test() {
    local actual
    actual=$(calc_next_version "$1" "$2" "$3" "$4")
    [[ "$actual" == "$5" ]] || { echo "FAIL $1.$2.$3 hotfix=$4 expected $5 got $actual" >&2; exit 1; }
    echo "ok $1.$2.$3 hotfix=$4 -> $actual"
  }
  run_test 5 9 0 false 6.0.0
  run_test 7 8 9 true 7.9.0
  run_test 7 9 9 true 8.0.0
  run_test 6 0 0 true 6.0.1
  run_test 6 0 1 false 6.1.0
  run_test 6 9 5 false 7.0.0
  run_test 12 9 0 false 13.0.0
  run_test 0 1 0 false 0.2.0
  run_test 0 1 0 true 0.1.1
  echo "All version calculation tests passed"
  exit 0
fi
current_version=$(grep -oP '^version\s*=\s*"\K[0-9]+\.[0-9]+\.[0-9]+' "$CARGO_TOML" | head -1)
[[ -n "$current_version" ]] || { echo "ERROR: cannot read version from $CARGO_TOML" >&2; exit 1; }
IFS='.' read -r C_MAJOR C_MINOR C_PATCH <<< "$current_version"
BEST_TAG=""; TAG_MAJOR=0; TAG_MINOR=0; TAG_PATCH=0
while read -r raw_tag; do
  [[ -n "$raw_tag" ]] || continue
  clean_tag="${raw_tag#v}"
  if [[ "$clean_tag" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)$ ]]; then
    t_maj="${BASH_REMATCH[1]}"; t_min="${BASH_REMATCH[2]}"; t_pat="${BASH_REMATCH[3]}"
  elif [[ "$clean_tag" =~ ^([0-9]+)\.([0-9]+)$ ]]; then
    t_maj="${BASH_REMATCH[1]}"; t_min="${BASH_REMATCH[2]}"; t_pat=0
  else
    continue
  fi
  if [[ "$t_maj" -gt "$TAG_MAJOR" ]] || [[ "$t_maj" -eq "$TAG_MAJOR" && "$t_min" -gt "$TAG_MINOR" ]] || [[ "$t_maj" -eq "$TAG_MAJOR" && "$t_min" -eq "$TAG_MINOR" && "$t_pat" -gt "$TAG_PATCH" ]]; then
    TAG_MAJOR=$t_maj; TAG_MINOR=$t_min; TAG_PATCH=$t_pat; BEST_TAG="$raw_tag"
  fi
done < <(git tag -l 2>/dev/null || true)
BASE_MAJOR=$C_MAJOR; BASE_MINOR=$C_MINOR; BASE_PATCH=$C_PATCH
if [[ -n "$BEST_TAG" ]] && { [[ "$TAG_MAJOR" -gt "$BASE_MAJOR" ]] || [[ "$TAG_MAJOR" -eq "$BASE_MAJOR" && "$TAG_MINOR" -gt "$BASE_MINOR" ]] || [[ "$TAG_MAJOR" -eq "$BASE_MAJOR" && "$TAG_MINOR" -eq "$BASE_MINOR" && "$TAG_PATCH" -gt "$BASE_PATCH" ]]; }; then
  BASE_MAJOR=$TAG_MAJOR; BASE_MINOR=$TAG_MINOR; BASE_PATCH=$TAG_PATCH
fi
within_24h=false
if [[ -n "$BEST_TAG" ]]; then
  tag_date=$(git log -1 --format=%aI "refs/tags/$BEST_TAG" 2>/dev/null || true)
  if [[ -n "$tag_date" ]]; then
    tag_epoch=$(date -d "$tag_date" +%s 2>/dev/null || echo 0)
    diff=$(( $(date +%s) - tag_epoch ))
    if [[ $diff -ge 0 && $diff -lt 86400 ]]; then within_24h=true; fi
  fi
fi
NEW_VERSION=$(calc_next_version "$BASE_MAJOR" "$BASE_MINOR" "$BASE_PATCH" "$within_24h")
echo "Current Cargo.toml: $current_version"
echo "Highest Git tag: ${BEST_TAG:-<none>}"
echo "Within 24h window: $within_24h"
echo "Calculated version: $NEW_VERSION"
if [[ "${1:-}" == "--apply" ]]; then
  sed -i "s/^version = \"[0-9]*\.[0-9]*\.[0-9]*\"/version = \"${NEW_VERSION}\"/" "$CARGO_TOML"
  if [[ -f Cargo.lock ]]; then
    python3 - "$NEW_VERSION" <<'PYEOF'
import pathlib, re, sys
p = pathlib.Path("Cargo.lock")
t = p.read_text()
t = re.sub(r'(\[\[package\]\]\nname = "tailscale-splitter"\nversion = ")[^"]+(")', r'\g<1>' + sys.argv[1] + r'\g<2>', t, count=1)
p.write_text(t)
PYEOF
  fi
  grep -q "^version = \"${NEW_VERSION}\"" "$CARGO_TOML"
  echo "Applied $NEW_VERSION"
fi
if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
  {
    echo "version=${NEW_VERSION}"
    echo "tag=v${NEW_VERSION}"
    echo "within_24h=${within_24h}"
    echo "previous_version=${BASE_MAJOR}.${BASE_MINOR}.${BASE_PATCH}"
    echo "previous_tag=${BEST_TAG}"
  } >> "$GITHUB_OUTPUT"
fi

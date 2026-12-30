#!/usr/bin/env bash
# Refuses a release whose tag, `__version__` and CHANGELOG.md disagree, or whose
# commit is not on `main` with a green CI. Run by release.yml from the
# repository root, before the build.
#
# On a `v*` tag every problem is an error. On a branch (the usual TestPyPI dry
# run) there is no tag to check, and a changelog problem is only a warning.
set -euo pipefail

failed=0
error() { echo "::error::$1"; failed=1; }

version=$(sed -nE 's/^__version__ = "([^"]+)"$/\1/p' __init__.py)
if [[ -z $version ]]; then
  echo "::error::No __version__ found in __init__.py."
  exit 1
fi

on_tag=false
changelog_problem() { echo "::warning::$1"; }
if [[ ${GITHUB_REF_TYPE:-} == tag ]]; then
  on_tag=true
  changelog_problem() { error "$1"; }
fi

if $on_tag; then
  if [[ $GITHUB_REF_NAME != "v$version" ]]; then
    error "The tag is $GITHUB_REF_NAME, but __version__ is $version (expected the tag v$version)."
  fi
  # The GitHub Release takes its notes from the tag's message, after PyPI has
  # the package. A lightweight tag has no message.
  type=$(gh api "repos/$GITHUB_REPOSITORY/git/ref/tags/$GITHUB_REF_NAME" --jq .object.type)
  if [[ $type != tag ]]; then
    error "$GITHUB_REF_NAME is a lightweight tag. Use 'git tag -a': its message becomes the release notes."
  else
    notes=$(.github/scripts/release-notes.sh)
    if [[ -z ${notes//[[:space:]]/} ]]; then
      error "The tag $GITHUB_REF_NAME has no message. It becomes the release notes."
    fi
    # For whoever approves the upload: the run's page shows it.
    printf '# Release notes of %s\n\n%s\n' "$GITHUB_REF_NAME" "$notes" >>"${GITHUB_STEP_SUMMARY:-/dev/null}"
  fi

  commit=$(git rev-parse HEAD)
  # `behind` or `identical`: main contains the commit.
  position=$(gh api "repos/$GITHUB_REPOSITORY/compare/main...$commit" --jq .status)
  if [[ $position != behind && $position != identical ]]; then
    error "The tagged commit $commit is not on main ($position). Merge it first, then tag main."
  fi
  ci=$(gh api "repos/$GITHUB_REPOSITORY/commits/$commit/check-runs?check_name=ci-passed&filter=latest" \
    --jq '[.check_runs[] | select(.app.slug == "github-actions") | .conclusion // .status] | unique | join(", ")')
  if [[ $ci != success ]]; then
    error "ci-passed on $commit is '${ci:-missing}', not 'success'. Once CI on main is green, re-run this job."
  fi
fi

heading=$(grep -m 1 -F "## $version - " CHANGELOG.md || true)
if [[ ! $heading =~ \ -\ [0-9]{4}-[0-9]{2}-[0-9]{2}$ ]]; then
  changelog_problem "CHANGELOG.md has no '## $version - YYYY-MM-DD' heading (found: '${heading:-nothing}')."
fi
# Entries still under "Unreleased" would ship without being in the release's
# section. Empty `### Added` and similar subheadings are not entries.
if awk '
  /^##[[:space:]]/ { if (found) exit; found = (tolower($0) ~ /^##[[:space:]]+\[?unreleased\]?[[:space:]]*$/); next }
  found && NF && !/^###/ { n = 1 }
  END { exit !n }
' CHANGELOG.md; then
  changelog_problem "CHANGELOG.md still has entries under '## Unreleased'. Move them under '## $version - <date>'."
fi

if ((failed)); then
  exit 1
fi
echo "Version $version: checks done."

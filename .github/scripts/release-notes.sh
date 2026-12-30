#!/usr/bin/env bash
# Prints the message of the annotated tag $GITHUB_REF_NAME: the release notes.
#
# Asks GitHub, not the local clone. `gh release create --notes-from-tag` takes the
# commit's message without a word when the clone has no annotated tag, and older
# versions of actions/checkout replaced the tag: up to 0.2.0b1, every GitHub Release
# got the commit's message. Asking for a tag object fails on a lightweight tag.
set -euo pipefail

sha=$(gh api "repos/$GITHUB_REPOSITORY/git/ref/tags/$GITHUB_REF_NAME" --jq .object.sha)
# A signed tag has its signature at the end of the message.
gh api "repos/$GITHUB_REPOSITORY/git/tags/$sha" --jq .message |
  sed '/^-----BEGIN [A-Z ]*-----$/,$d'

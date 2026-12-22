#!/bin/sh
# Checks the Developer Certificate of Origin of every commit in BASE..HEAD,
# merges included: its message carries a `Signed-off-by:` trailer naming
# its author exactly, as `git commit -s` writes it (CONTRIBUTING.md). The
# DCO job of .github/workflows/pr.yml runs it on each pull request and on
# each push to main.
#
#   sh scripts/dco.sh <base> <head>
#
# A BASE of zeros (a push that creates the branch) checks every commit
# HEAD reaches. A range that git cannot resolve, or that holds no commit,
# fails.
#
# Dependabot cannot certify the DCO. Its commits are exempt only when the
# workflow vouches for them through the environment, which a commit cannot
# forge, and even then only commits whose author is Dependabot's identity:
# - on a pull request, DCO_PR_AUTHOR, the pull request author's login, is
#   `dependabot[bot]` and DCO_HEAD_REPOSITORY, the repository the pull
#   request comes from, equals DCO_REPOSITORY, this one;
# - on a push, DCO_EVENT is `push`: only maintainers push to main, and a
#   Dependabot commit reaches it through a pull request this check passed.
set -eu

if [ $# -ne 2 ]; then
  echo "usage: sh scripts/dco.sh <base> <head>" >&2
  exit 2
fi
BASE=$1
HEAD=$2
DEPENDABOT_LOGIN='dependabot[bot]'
DEPENDABOT='dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>'

dependabot_vouched=false
if [ "${DCO_EVENT:-}" = push ]; then
  dependabot_vouched=true
elif [ "${DCO_PR_AUTHOR:-}" = "$DEPENDABOT_LOGIN" ] && [ -n "${DCO_REPOSITORY:-}" ] &&
  [ "${DCO_HEAD_REPOSITORY:-}" = "$DCO_REPOSITORY" ]; then
  dependabot_vouched=true
fi

case $BASE in
  '')
    echo "an empty base names no commit" >&2
    exit 2
    ;;
  *[!0]*) range="$BASE..$HEAD" ;;
  *) range=$HEAD ;;
esac
commits=$(git rev-list "$range")
if [ -z "$commits" ]; then
  echo "no commit in $range" >&2
  exit 1
fi

unsigned=0
for commit in $commits; do
  author=$(git show -s --format='%an <%ae>' "$commit")
  if [ "$dependabot_vouched" = true ] && [ "$author" = "$DEPENDABOT" ]; then
    continue
  fi
  if git show -s --format='%(trailers:key=Signed-off-by,valueonly)' "$commit" |
    grep -qxF "$author"; then
    continue
  fi
  echo "$(git show -s --format='%h %s' "$commit"): no Signed-off-by: $author" >&2
  unsigned=$((unsigned + 1))
done

if [ "$unsigned" -ne 0 ]; then
  echo "$unsigned commit(s) without a sign-off by their author; amend with git commit -s" >&2
  exit 1
fi

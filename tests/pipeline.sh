#!/bin/bash
# pipeline.sh [-h] plan BASE HEAD | names | passed SHA WHAT | apt PACKAGE... : what the workflows
# in .github/workflows have in common.
#
#   tests/pipeline.sh plan BASE HEAD       which checks the change from BASE to HEAD needs
#   tests/pipeline.sh names < FILE         the same, for a list of file names, one a line
#   tests/pipeline.sh passed SHA WHAT      the run of checks.yml in which the commit SHA has
#                                          passed WHAT already: program or pages
#   tests/pipeline.sh apt PACKAGE...       installs packages on a runner
#
# plan and names print two lines, program=true or program=false and pages=true or pages=false.
#   program   the checks of the program are needed: tests/unit-check.sh and, as root on three
#             runner images, tests/compat-check.sh with memory images, which takes half an
#             hour because it reads the 16 GiB of memory of a runner several times and
#             searches them for keys. A change needs them unless every file it touches is
#             known to be no part of the program and of its checks: the pages, the files
#             that build them, and the texts and settings of the repository. A file that
#             this script does not know counts as the program.
#   pages     tests/pages-check.sh is needed: a file of the pages or of what builds them is
#             touched, or the program is, whose version the pages name.
# plan reads the names from git. Where BASE is empty, is the zeros that git gives for no
# commit, or is no commit of this repository, both lines say true: what cannot be compared
# is checked in full.
#
# passed asks GitHub for the runs of checks.yml that ended with success for SHA and prints
# the number of the first in which the jobs of WHAT ran and were not left out. Status 1 where
# there is none or GitHub cannot be asked, so that the caller then runs the checks itself. It
# needs gh, with GH_TOKEN and GITHUB_REPOSITORY in the environment as a workflow has them.
#
# apt runs "apt-get update" and "apt-get install" with sudo, up to three times. An update
# that could not reach every source is no error by itself: a runner image also lists sources
# that are not Ubuntu's, and when one of them is out of order the lists that did come are
# used. The install decides.
#
# Exit status 0, 1 as said above or where a command fails, 2 for a wrong call.
set -u
usage() {
    local line
    while IFS= read -r line; do
        case $line in '#!'*) ;; '#'*) printf '%s\n' "$line" ;; *) break ;; esac
    done < "$0"
}
wrong() { printf 'usage: pipeline.sh plan BASE HEAD | names | passed SHA program|pages | apt PACKAGE...\n' >&2; exit 2; }

# reads file names and prints the two lines
names() {
    local f program=false pages=false
    while IFS= read -r f; do
        case $f in
            '') ;;
            docs/*|overrides/*|zensical.toml|requirements.in|requirements.txt|tests/pages-check.sh)
                pages=true ;;
            README.md|CLAUDE.md|LICENSE|.gitignore|.github/dependabot.yml) ;;
            # the self-test runs for every change, so a change of it needs no more
            tests/selftest.sh) ;;
            # these three do not run the checks of the program: pages.yml publishes the
            # pages, release.yml a release, and distros.yml starts itself when it changes
            .github/workflows/pages.yml|.github/workflows/release.yml|.github/workflows/distros.yml) ;;
            *)  program=true ;;
        esac
    done
    [ "$program" = false ] || pages=true
    printf 'program=%s\npages=%s\n' "$program" "$pages"
}

case ${1:-} in
    -h|--help) usage; exit 0 ;;
    plan)
        [ $# -eq 3 ] && [ -n "$3" ] || wrong
        base=$2 head=$3
        case $base in ''|*[!0]*) ;; *) base= ;; esac        # only zeros: no commit
        if [ -z "$base" ] || ! git cat-file -e "$base^{commit}" 2> /dev/null; then
            printf 'program=true\npages=true\n'; exit 0
        fi
        # without renames, so that a file that is moved counts at both of its places
        list=$(git diff --name-only --no-renames "$base" "$head" --) || exit 1
        printf '%s\n' "$list" | names
        ;;
    names)
        [ $# -eq 1 ] || wrong
        names
        ;;
    passed)
        [ $# -eq 3 ] || wrong
        case $3 in
            program) job='startswith("compat")' ;;
            pages)   job='. == "pages"' ;;
            *) wrong ;;
        esac
        repo=${GITHUB_REPOSITORY:?pipeline.sh: GITHUB_REPOSITORY is not set}
        runs=$(gh api "repos/$repo/actions/workflows/checks.yml/runs?head_sha=$2&status=success&per_page=30" \
                   --jq '.workflow_runs[].id') || exit 1
        for run in $runs; do
            # a job that was left out has the conclusion "skipped", and a matrix that was
            # left out is one such job
            n=$(gh api "repos/$repo/actions/runs/$run/jobs?per_page=100" \
                    --jq "[.jobs[] | select(.conclusion == \"success\") | .name | select($job)] | length") || exit 1
            if [ "${n:-0}" -gt 0 ]; then printf '%s\n' "$run"; exit 0; fi
        done
        exit 1
        ;;
    apt)
        [ $# -ge 2 ] || wrong
        shift
        for try in 1 2 3; do
            sudo apt-get update -q || echo "pipeline.sh: apt-get update did not reach every source"
            sudo apt-get install -y -q --no-install-recommends "$@" && exit 0
            echo "pipeline.sh: apt-get install failed, attempt $try of 3" >&2
            sleep $((try * 10))
        done
        exit 1
        ;;
    *) wrong ;;
esac

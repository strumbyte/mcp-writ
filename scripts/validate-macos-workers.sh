#!/usr/bin/env bash
# What no machine has shown yet about `policy version=4` on macOS: that the
# processes of a `workers "split"` server stay apart, that a server without the
# permission starts no child process, and that a denied part of an allowed
# folder stays closed. Run on a Mac with rustc and cargo:
#
#   scripts/validate-macos-workers.sh
#
# Each of the three is judged on its own. The record, with the versions the
# result holds for, goes to .local/macos-workers/<utc>/result.txt. Exits
# non-zero unless all three passed; a test that did not run is no pass.
set -u -o pipefail

child_ban="a_process_without_the_permission_starts_no_other"
partial_deny="a_denied_part_stays_closed_in_a_folder_the_server_may_write"

[ "$(uname -s)" = "Darwin" ] || { echo "this has to run on macOS" >&2; exit 1; }
cd "$(dirname "$0")/.." || exit 1
run_dir=".local/macos-workers/$(date -u +%Y%m%d-%H%M%S)"
mkdir -p "$run_dir" || exit 1
log="$run_dir/test-output.txt"
record="$run_dir/result.txt"

export MCP_WRIT_REQUIRE_E2E_TESTS=1
listed=$(cargo test --locked --test workers_e2e -- --list | sed -n 's/: test$//p')
[ -n "$listed" ] || { echo "the tests could not be built or listed" >&2; exit 1; }
# With one thread a test's name and its result would not share a line.
cargo test --locked --no-fail-fast --test workers_e2e -- --test-threads=4 2>&1 | tee "$log"

# A test counts only with the result `ok` in the output.
passed() { grep -Eq "^test $1 \.\.\. ok$" "$log"; }

failed_all=0
judge() {
    local name="$1" missing="" test
    shift
    for test in "$@"; do
        passed "$test" || missing="$missing $test"
    done
    if [ -z "$missing" ] && [ $# -gt 0 ]; then
        echo "$name: passed ($# tests)"
    else
        echo "$name: NOT PASSED:$missing"
        return 1
    fi
}

split=()
for test in $listed; do
    case "$test" in
        "$child_ban" | "$partial_deny") ;;
        *) split+=("$test") ;;
    esac
done
{
    echo "mcp-writ $(git rev-parse HEAD)$(git diff --quiet HEAD || echo ' with local changes')"
    echo "macOS $(sw_vers -productVersion) ($(sw_vers -buildVersion)) $(uname -m)"
    rustc --version
} >"$record"
judge "separate processes" "${split[@]}" >>"$record" || failed_all=1
judge "no child processes" "$child_ban" >>"$record" || failed_all=1
judge "a denied part of an allowed folder" "$partial_deny" >>"$record" || failed_all=1

echo
cat "$record"
echo "Record: $record"
exit "$failed_all"

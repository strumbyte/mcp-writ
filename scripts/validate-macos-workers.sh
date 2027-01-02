#!/usr/bin/env bash
# Whether `policy version=4` holds on this Mac: that the processes of a
# `workers "split"` server stay apart, that a server without the permission
# starts no child process, and that a denied part of an allowed folder stays
# closed, and that each process connects only to where its tools may, also in
# programs that know no proxy. Also, that a server of an older version sees no
# other process. CI has no macOS runner for it. Run on a Mac with rustc and
# cargo, connected to a network. Node.js and Python, if they are on the PATH and
# not those of macOS, are tried too:
#
#   scripts/validate-macos-workers.sh
#
# Each of the five is judged on its own. The record, with the versions the
# result holds for, goes to .local/macos-workers/<utc>/result.txt. Exits
# non-zero unless all five passed and the whole run succeeded; a test that did
# not run is no pass.
set -u -o pipefail

child_ban="a_process_without_the_permission_starts_no_other"
partial_deny="a_denied_part_stays_closed_in_a_folder_the_server_may_write"
network=(
    each_process_connects_only_to_where_its_tool_may
    one_process_for_all_tools_connects_only_to_where_they_may
    a_process_with_a_proxy_still_reaches_the_ports_of_this_machine_it_may
    a_deny_for_this_machine_is_not_lost_beside_its_port
    a_private_address_is_reached_only_where_a_rule_names_it
    a_program_started_by_a_shell_connects_only_to_where_its_tool_may
    servers_that_know_no_proxy_connect_only_to_where_they_may
    no_service_of_the_system_connects_for_a_process_that_may_not
)
older="an_older_version_sees_no_other_process_and_copies_no_folder"

[ "$(uname -s)" = "Darwin" ] || { echo "this has to run on macOS" >&2; exit 1; }
cd "$(dirname "$0")/.." || exit 1
run_dir=".local/macos-workers/$(date -u +%Y%m%d-%H%M%S)"
mkdir -p "$run_dir" || exit 1
log="$run_dir/test-output.txt"
record="$run_dir/result.txt"

export MCP_WRIT_REQUIRE_E2E_TESTS=1
listed=$(cargo test --locked --test workers_e2e -- --list | sed -n 's/: test$//p')
[ -n "$listed" ] || { echo "the tests could not be built or listed" >&2; exit 1; }
failed_all=0
run="passed"
# With one thread a test's name and its result would not share a line.
cargo test --locked --no-fail-fast --test workers_e2e -- --test-threads=4 2>&1 | tee "$log" || {
    run="FAILED (status $?)"
    failed_all=1
}

# A test counts only with the result `ok` in the output.
passed() { grep -Eq "^test $1 \.\.\. ok$" "$log"; }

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
    case " $child_ban $partial_deny $older ${network[*]} " in
        *" $test "*) ;;
        *) split+=("$test") ;;
    esac
done
{
    echo "mcp-writ $(git rev-parse HEAD)$(git diff --quiet HEAD || echo ' with local changes')"
    echo "macOS $(sw_vers -productVersion) ($(sw_vers -buildVersion)) $(uname -m)"
    rustc --version
    echo "whole test run: $run"
} >"$record"
judge "separate processes" "${split[@]}" >>"$record" || failed_all=1
judge "no child processes" "$child_ban" >>"$record" || failed_all=1
judge "a denied part of an allowed folder" "$partial_deny" >>"$record" || failed_all=1
judge "destinations of each process" "${network[@]}" >>"$record" || failed_all=1
judge "versions 1 to 3" "$older" >>"$record" || failed_all=1
# Which of the programs on this Mac were tried.
grep -E '^RECORD: (node|like npx|python3)[^:]*: ' "$log" >>"$record"

echo
cat "$record"
echo "Record: $record"
exit "$failed_all"

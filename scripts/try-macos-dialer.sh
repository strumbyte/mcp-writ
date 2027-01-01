#!/usr/bin/env bash
# Whether programs that know nothing of proxies get out through the proxy of
# their process on this Mac, with the library prototypes/macos-dialer/dialer.rs
# loaded into them. A trial: mcp-writ itself does not load it yet. Run on a Mac
# with rustc and cargo, connected to the Internet:
#
#   scripts/try-macos-dialer.sh [program ...]
#
# It tries every node, python3 and curl on the PATH, the curl of Homebrew, and
# the programs given, whose names have to begin with one of the three. Each
# runs under `macos-proxy-run`, which lets it reach only example.com, and is
# told not to use a proxy. The tries:
#
#   without  the library: nothing may get out
#   name     http://example.com
#   denied   http://example.org: has to be refused
#   blocking, v6 (python3)
#            a connection that waits for its answer, and one on an IPv6 socket
#   shell    the program started by /bin/bash, which drops the library
#
# The record goes to .local/macos-dialer/<utc>/result.txt. Exits non-zero if
# something got out that may not, or if no program got out with the library.
set -u -o pipefail

[ "$(uname -s)" = "Darwin" ] || { echo "this has to run on macOS" >&2; exit 1; }
cd "$(dirname "$0")/.." || exit 1
run_dir="$PWD/.local/macos-dialer/$(date -u +%Y%m%d-%H%M%S)"
mkdir -p "$run_dir/library" || exit 1
record="$run_dir/result.txt"
log="$run_dir/log.txt"
library="$run_dir/library/libdialer.dylib"

cargo build --locked || exit 1
rustc --edition 2024 --crate-type cdylib -O -C panic=abort -C strip=symbols \
    -o "$library" prototypes/macos-dialer/dialer.rs || exit 1

cat >"$run_dir/probe.js" <<'JS'
fetch(process.argv[2]).then(r => r.text()).then(t => console.log(t ? "GOT OUT" : "empty"))
    .catch(e => console.log("refused:", e.cause ? e.cause.code || e.cause.message : e.message));
JS
cat >"$run_dir/probe.py" <<'PY'
import socket, sys
from urllib.parse import urlsplit
host, way = urlsplit(sys.argv[1]).hostname, sys.argv[2]
try:
    if way == "v6":
        s = socket.socket(socket.AF_INET6)
        s.connect(("::ffff:" + socket.gethostbyname(host), 80))
    else:
        # With a time limit, Python does not let `connect` wait.
        s = socket.create_connection((host, 80), None if way == "blocking" else 20)
    s.sendall(b"GET / HTTP/1.1\r\nHost: " + host.encode() + b"\r\nConnection: close\r\n\r\n")
    print("GOT OUT" if s.recv(9) == b"HTTP/1.1 " else "empty")
except OSError as e:
    print("refused:", type(e).__name__, e)
PY

programs=()
add() {
    local seen
    [ -x "$1" ] || return 0
    for seen in ${programs[@]+"${programs[@]}"}; do
        [ "$seen" = "$1" ] && return 0
    done
    programs+=("$1")
}
for name in node python3 curl; do
    while IFS= read -r found; do add "$found"; done < <(type -aP "$name")
done
add /opt/homebrew/opt/curl/bin/curl
add /usr/local/opt/curl/bin/curl
for given in "$@"; do add "$given"; done

real() { perl -MCwd=realpath -e 'print realpath($ARGV[0])' "$1"; }

# run <with|without> <program> <command...>: its last line, or how it failed.
run() {
    local how="$1" program="$2" home policy digest said load=()
    shift 2
    # What the program loads from: its own place, and that of Homebrew.
    home="$(dirname "$(dirname "$(real "$program")")")"
    policy="$run_dir/policy.kdl"
    {
        echo 'policy version=1'
        echo 'defaults {'
        echo '    filesystem {'
        echo '        allow "/" mode="read"'
        echo "        allow \"$run_dir/library/**\" mode=\"exec\""
        for dir in "$home" /opt/homebrew /usr/local /Library/Frameworks; do
            [ -d "$dir" ] && [ "$dir" != / ] && [ "$dir" != /usr ] &&
                echo "        allow \"$dir/**\" mode=\"exec\""
        done
        echo '    }'
        echo '    network { allow host="example.com" port=80 }'
        echo '}'
        echo 'sandbox require_lifetime_boundary=#false'
        echo 'server "probe" { tool "probe" }'
    } >"$policy"
    digest="$(target/debug/mcp-writ policy resolve --policy "$policy" --server probe \
        --format json 2>>"$log" | sed -En 's/.*"hash":"(sha256:[0-9a-f]{64})".*/\1/p')"
    [ "$how" = with ] && load=("DYLD_INSERT_LIBRARIES=$library")
    echo "== $how: $program: $*" >>"$log"
    said="$(MCP_WRIT_POLICY_APPROVAL_SHA256="$digest" target/debug/mcp-writ macos-proxy-run \
        --policy "$policy" --server probe --audit-log "$run_dir/audit.jsonl" -- \
        /usr/bin/env -u NODE_USE_ENV_PROXY ${load[@]+"${load[@]}"} "$@" 2>>"$log")"
    echo "$said" >>"$log"
    said="$(printf '%s\n' "$said" | grep -E '^(GOT OUT|refused:|empty|[0-9]{3}$)' | tail -1)"
    # What curl says: the status of the answer, if there was one.
    case "$said" in
        000) said="refused: see log.txt" ;;
        [0-9][0-9][0-9]) said="GOT OUT" ;;
    esac
    echo "${said:-did not run, see log.txt}"
}

# try <with|without> <program> <url> [way]
try() {
    local how="$1" program="$2" url="$3" way="${4:-}"
    case "$(basename "$program")" in
        node*) run "$how" "$program" "$program" "$run_dir/probe.js" "$url" ;;
        python*) run "$how" "$program" "$program" -I "$run_dir/probe.py" "$url" "$way" ;;
        curl*)
            run "$how" "$program" "$program" -sS -m 20 --noproxy '*' -o /dev/null \
                -w '%{http_code}\n' "$url"
            ;;
        *) echo "unknown program" ;;
    esac
}

failed=0
worked=0
say() { printf '  %-9s %s\n' "$1" "$2" | tee -a "$record"; }
{
    echo "mcp-writ $(git rev-parse HEAD)$(git diff --quiet HEAD || echo ' with local changes')"
    echo "macOS $(sw_vers -productVersion) ($(sw_vers -buildVersion)) $(uname -m)"
} | tee "$record"
for program in ${programs[@]+"${programs[@]}"}; do
    signed="$(codesign -d --entitlements - "$program" 2>&1)"
    runtime="$(codesign -dv "$program" 2>&1 | grep -Eo 'flags=[^ ]+')"
    allows=no
    case "$signed" in *allow-dyld-environment-variables* | *get-task-allow*) allows=yes ;; esac
    {
        echo
        echo "$program"
        echo "  $(real "$program") (${runtime:-not signed}, allows DYLD_ variables: $allows)"
    } | tee -a "$record"

    result="$(try without "$program" http://example.com/)"
    say without "$result"
    [ "$result" = "GOT OUT" ] && failed=1
    result="$(try with "$program" http://example.com/)"
    say name "$result"
    [ "$result" = "GOT OUT" ] && worked=1
    result="$(try with "$program" http://example.org/)"
    say denied "$result"
    [ "$result" = "GOT OUT" ] && failed=1
    case "$(basename "$program")" in
        python*)
            for way in blocking v6; do
                say "$way" "$(try with "$program" http://example.com/ "$way")"
            done
            ;;
        node*)
            say shell "$(run with "$program" /bin/bash -c '"$0" "$@"; :' \
                "$program" "$run_dir/probe.js" http://example.com/)"
            ;;
    esac
done
[ "$worked" = 1 ] || failed=1
echo
echo "Record: $record"
exit "$failed"

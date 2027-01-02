#!/usr/bin/env bash
# Trial 2 of docs/windows-destinations.ja.md: the library, in Wine.
#
#   check.sh <folder for work> <folder of Windows programs>
#
# The second one holds the unpacked archives of node, python, MinGit and
# PowerShell as node/, python/, git/ and dotnet/. What is missing there is
# left out.
# Wine has no AppContainer, so this says nothing about what is closed.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1"
work=$(cd "$1" && pwd) programs=$(cd "$2" && pwd)
rust=(-Clinker=x86_64-w64-mingw32-gcc --target x86_64-pc-windows-gnu -O --edition=2024 -Cstrip=symbols)
# In the repository, for its version of Rust.
(cd "$here" && rustc "${rust[@]}" --crate-type=cdylib -Cpanic=abort library/dialer.rs -o "$work/dialer.dll" \
  && rustc "${rust[@]}" launch.rs -o "$work/launch.exe" \
  && rustc "${rust[@]}" cases/direct.rs -o "$work/direct.exe")
GOOS=windows go build -o "$work/case.exe" "$here/cases/main.go"
cp "$here"/cases/{node.js,python.py,dotnet.ps1} "$work"
if [ ! -d "$work/repo.git" ]; then
  git init -q "$work/repo"
  git -C "$work/repo" -c user.name=trial -c user.email=trial@example.com commit -q --allow-empty -m trial
  git clone -q --bare "$work/repo" "$work/repo.git"
  git -C "$work/repo.git" update-server-info
  # A package for npx, and what a registry says about it.
  mkdir -p "$work/npm/files"
  cp "$here/cases/node.js" "$work/npm/files/index.js"
  sed -i '1i #!/usr/bin/env node' "$work/npm/files/index.js"
  echo '{"name":"trial-tool","version":"1.0.0","bin":"index.js"}' > "$work/npm/files/package.json"
  (cd "$work/npm" && npm pack --silent ./files > /dev/null)
  echo '{"name":"trial-tool","dist-tags":{"latest":"1.0.0"},"versions":{"1.0.0":{"name":"trial-tool","version":"1.0.0","bin":{"trial-tool":"index.js"},"dist":{"tarball":"http://api.trial.test/npm/trial-tool-1.0.0.tgz"}}}}' \
    > "$work/npm/trial-tool"
  openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=api.trial.test -days 2 \
    -keyout "$work/key" -out "$work/cert" 2>/dev/null
  cat "$work/key" "$work/cert" > "$work/pem"
fi
rm -f "$work/ports"
python3 "$here/relay.py" "$work/ports" "$work/asked" "$work" "$work/pem" &
relay=$!
trap 'kill $relay' EXIT
until [ -s "$work/ports" ]; do sleep 0.1; done
port=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["proxy"])' "$work/ports")
export WINEPREFIX="$work/wine" WINEDEBUG=${WINEDEBUG:--all}
# Wine does not get on with every variable that may be set here.
inside() {
  cd "$work"
  env -i PATH=/usr/bin:/bin HOME="$work" WINEPREFIX="$WINEPREFIX" WINEDEBUG="$WINEDEBUG" \
    HTTPS_PROXY="http://trial:secret@127.0.0.1:$port" MCP_WRIT_LOCAL_PORTS=8123 NODE_OPTIONS="${NODE_OPTIONS:-}" \
    timeout "${limit:-100}" wine "$work/launch.exe" "$(winepath -w "$work/dialer.dll")" "$@" 2>&1 || echo "FAIL ended with $?"
}
winepath() { env -i PATH=/usr/bin:/bin HOME="$work" WINEPREFIX="$WINEPREFIX" WINEDEBUG=-all /usr/bin/winepath "$@"; }
case ${3:-all} in all | direct) inside "$work/direct.exe" ;; esac
case ${3:-all} in all | go) inside "$work/case.exe" ;; esac
node=$(find "$programs/node" -name node.exe 2>/dev/null | head -1)
case ${3:-all} in all | node) [ -z "$node" ] || inside "$node" "$(winepath -w "$work/node.js")" ;; esac
python=$(find "$programs/python" -name python.exe 2>/dev/null | head -1)
case ${3:-all} in all | python) [ -z "$python" ] || inside "$python" "$(winepath -w "$work/python.py")" ;; esac
git=$(find "$programs/git" -path '*mingw64/bin/git.exe' 2>/dev/null | head -1)
case ${3:-all} in all | git)
  if [ -n "$git" ]; then
    out=$(inside "$git" ls-remote http://api.trial.test/repo.git)
    case $out in *HEAD*) echo 'ok git, which starts a program with libcurl' ;; *) echo "FAIL git $out" ;; esac
  fi ;;
esac
case ${3:-all} in all | npx)
  if [ -n "$node" ]; then
    # As in cases/node.js: an option that Wine 9 does not know.
    echo "require('net').Socket.prototype.setKeepAlive = function () { return this }" > "$work/wine.js"
    rm -rf "$WINEPREFIX"/drive_c/users/*/AppData/Local/npm-cache
    out=$(NODE_OPTIONS="--require ./wine.js" inside "$(winepath -w "$(dirname "$node")/npx.cmd")" --yes \
      --noproxy=api.trial.test --registry=http://api.trial.test/npm/ trial-tool)
    # The cmd of Wine cannot run what npm writes to start the tool, so this
    # ends where it is installed.
    if [ -n "$(find "$WINEPREFIX" -path '*_npx*trial-tool/index.js')" ]; then
      echo 'ok npx installs a package'
    else
      echo "FAIL npx $out"
    fi
  fi ;;
esac
case ${3:-all} in all | without)
  # Without the library nothing of this must work, or the rest shows nothing.
  out=$(env -i PATH=/usr/bin:/bin HOME="$work" WINEPREFIX="$WINEPREFIX" WINEDEBUG=-all \
    timeout 60 wine "$work/case.exe" child 2>&1 || true)
  case $out in *'FAIL go child'*) echo 'ok without the library it fails' ;; *) echo "FAIL without the library: $out" ;; esac ;;
esac
# PowerShell itself does not run in Wine 9: no line at all.
dotnet=$(find "$programs/dotnet" -name pwsh.exe 2>/dev/null | head -1)
case ${3:-all} in all | dotnet)
  [ -z "$dotnet" ] || inside "$dotnet" -NoProfile -File "$(winepath -w "$work/dotnet.ps1")" ;;
esac
echo '--- what the relay was asked for'
sort "$work/asked" | uniq -c

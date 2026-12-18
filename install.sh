#!/usr/bin/env bash
# Installs everything sherlock-triage uses, into your home folder.
# Only the apt line needs sudo; everything else is per-user.
set -euo pipefail

TOOLS="${SHERLOCK_TOOLS:-$HOME/tools}"
BIN="$HOME/.local/bin"
HERE="$(cd "$(dirname "$0")" && pwd)"
EZ_URL="https://download.ericzimmermanstools.com/net"
mkdir -p "$TOOLS/ez" "$BIN"
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT

say() { printf '\n\e[36m==>\e[0m \e[1m%s\e[0m\n' "$*"; }

say "System packages (sudo)"
sudo apt-get update -qq
# libicu-dev pulls in the ICU library .NET needs; minimal installs don't have it
sudo apt-get install -y -qq p7zip-full curl unzip pipx libicu-dev >/dev/null

say "Hayabusa (latest Linux release)"
URL=$(curl -sL https://api.github.com/repos/Yamato-Security/hayabusa/releases/latest \
  | python3 -c 'import json,re,sys; print(next(a["browser_download_url"] for a in json.load(sys.stdin)["assets"] if re.search(r"lin-x64-gnu\.zip$", a["name"])))')
echo "    $URL"
curl -sL "$URL" -o "$TMP/hayabusa.zip"
rm -f "$TOOLS"/hayabusa/hayabusa-*-lin-x64-*   # drop older versions
unzip -oq "$TMP/hayabusa.zip" -d "$TOOLS/hayabusa"
HB=$(ls "$TOOLS"/hayabusa/hayabusa-*-lin-x64-gnu | sort -V | tail -n1)
chmod +x "$HB"
(cd "$TOOLS/hayabusa" && "$HB" update-rules -q >/dev/null) && echo "    rules updated"

say ".NET 10 runtime (for Eric Zimmerman's tools)"
curl -sL https://dot.net/v1/dotnet-install.sh -o "$TMP/dotnet-install.sh"
bash "$TMP/dotnet-install.sh" --channel 10.0 --runtime dotnet >/dev/null
"$HOME/.dotnet/dotnet" --list-runtimes

say "Eric Zimmerman's tools"
for t in EvtxECmd MFTECmd PECmd RECmd; do
  curl -sL "$EZ_URL/$t.zip" -o "$TMP/$t.zip"
  unzip -oq "$TMP/$t.zip" -d "$TOOLS/ez/$t"
  echo "    $t"
done

say "Volatility 3"
pipx install volatility3 >/dev/null 2>&1 || true
pipx upgrade volatility3 >/dev/null 2>&1 || true
[ -x "$BIN/vol" ] && echo "    vol ok" || echo "    vol install failed"

say "Linking the sherlock command into $BIN"
ln -sf "$HERE/sherlock" "$BIN/sherlock"
case ":$PATH:" in *":$BIN:"*) ;; *) pipx ensurepath >/dev/null 2>&1; echo "    added $BIN to your PATH; open a new terminal";; esac

say "Done. Try: sherlock --help"

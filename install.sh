#!/usr/bin/env bash
# Installs everything sherlock-triage uses, into your home folder.
# Only the apt line needs sudo; everything else is per-user.
set -euo pipefail

TOOLS="${SHERLOCK_TOOLS:-$HOME/tools}"
BIN="$HOME/.local/bin"
HERE="$(cd "$(dirname "$0")" && pwd)"
EZ_URL="https://download.ericzimmermanstools.com/net"
mkdir -p "$TOOLS/ez" "$BIN"

say() { printf '\n\e[36m==>\e[0m \e[1m%s\e[0m\n' "$*"; }

say "System packages (sudo)"
sudo apt-get update -qq
sudo apt-get install -y -qq p7zip-full curl unzip pipx >/dev/null

say "Hayabusa (latest Linux release)"
URL=$(curl -sL https://api.github.com/repos/Yamato-Security/hayabusa/releases/latest \
  | python3 -c 'import json,re,sys; print(next(a["browser_download_url"] for a in json.load(sys.stdin)["assets"] if re.search(r"lin-x64-gnu\.zip$", a["name"])))')
echo "    $URL"
curl -sL "$URL" -o /tmp/hayabusa.zip
unzip -oq /tmp/hayabusa.zip -d "$TOOLS/hayabusa" && rm /tmp/hayabusa.zip
chmod +x "$TOOLS"/hayabusa/hayabusa-*-lin-x64-gnu
(cd "$TOOLS/hayabusa" && ./hayabusa-*-lin-x64-gnu update-rules -q)

say ".NET 10 runtime (for Eric Zimmerman's tools)"
curl -sL https://dot.net/v1/dotnet-install.sh -o /tmp/dotnet-install.sh
bash /tmp/dotnet-install.sh --channel 10.0 --runtime dotnet >/dev/null && rm /tmp/dotnet-install.sh
"$HOME/.dotnet/dotnet" --list-runtimes

say "Eric Zimmerman's tools"
for t in EvtxECmd MFTECmd PECmd RECmd; do
  curl -sL "$EZ_URL/$t.zip" -o "/tmp/$t.zip"
  unzip -oq "/tmp/$t.zip" -d "$TOOLS/ez/$t" && rm "/tmp/$t.zip"
  echo "    $t"
done

say "Volatility 3"
pipx install volatility3 >/dev/null 2>&1 || pipx upgrade volatility3 >/dev/null 2>&1 || true
command -v vol >/dev/null && echo "    vol ok"

say "Linking the sherlock command into $BIN"
ln -sf "$HERE/sherlock" "$BIN/sherlock"
case ":$PATH:" in *":$BIN:"*) ;; *) echo "    add $BIN to your PATH";; esac

say "Done. Try: sherlock --help"

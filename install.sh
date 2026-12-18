#!/usr/bin/env bash
# Installs everything Linux Sherlock Kit uses. Tools go in your home folder;
# only the apt line needs sudo.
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
# Ask GitHub for the latest release: download URL + the SHA-256 GitHub publishes for it
read -r URL DIGEST < <(curl -fsSL --retry 3 --retry-all-errors https://api.github.com/repos/Yamato-Security/hayabusa/releases/latest \
  | python3 -c 'import json,re,sys
a=next(a for a in json.load(sys.stdin)["assets"] if re.search(r"lin-x64-gnu\.zip$", a["name"]))
print(a["browser_download_url"], (a.get("digest") or "none").replace("sha256:",""))')
echo "    $URL"
curl -fsSL --retry 3 --retry-all-errors "$URL" -o "$TMP/hayabusa.zip"
if [ "$DIGEST" != none ]; then
  echo "$DIGEST  $TMP/hayabusa.zip" | sha256sum -c --quiet - || { echo "    SHA-256 mismatch, stopping"; exit 1; }
  echo "    SHA-256 verified"
else
  echo "    (GitHub published no checksum for this release; not verified)"
fi
rm -f "$TOOLS"/hayabusa/hayabusa-*-lin-x64-*   # drop older versions
unzip -oq "$TMP/hayabusa.zip" -d "$TOOLS/hayabusa"
HB=$(find "$TOOLS/hayabusa" -maxdepth 1 -name "hayabusa-*-lin-x64-gnu" | sort -V | tail -n1)
chmod +x "$HB"
(cd "$TOOLS/hayabusa" && "$HB" update-rules -q >/dev/null) && echo "    rules updated"

say ".NET 10 runtime (for Eric Zimmerman's tools)"
curl -fsSL --retry 3 --retry-all-errors https://dot.net/v1/dotnet-install.sh -o "$TMP/dotnet-install.sh"
bash "$TMP/dotnet-install.sh" --channel 10.0 --runtime dotnet >/dev/null
"$HOME/.dotnet/dotnet" --list-runtimes

say "Eric Zimmerman's tools"
for t in EvtxECmd MFTECmd PECmd RECmd; do
  curl -fsSL --retry 3 --retry-all-errors "$EZ_URL/$t.zip" -o "$TMP/$t.zip"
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

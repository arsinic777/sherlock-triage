#!/usr/bin/env bash
# Regression tests for the sherlock command.
#
#   tests/run-tests.sh
#
# Builds small password-protected zips (real Windows artifacts downloaded from the
# parsers' own public test suites, plus synthetic edge cases), runs sherlock on
# each, and checks the results. Needs the tools from install.sh and internet access.
set -uo pipefail

HERE="$(cd "$(dirname "$0")/.." && pwd)"
SHERLOCK="$HERE/sherlock"
WORK=$(mktemp -d); trap 'chmod -R u+w "$WORK" 2>/dev/null; rm -rf "$WORK"' EXIT
export SHERLOCK_HOME="$WORK/cases"
FIX="$WORK/fixtures"; mkdir -p "$FIX"
RAW=https://raw.githubusercontent.com/EricZimmerman
SAMPLES=https://raw.githubusercontent.com/Yamato-Security/hayabusa-sample-evtx/main
PASS=0; FAIL=0

check() {  # check <description> <command...>
  if "${@:2}" >/dev/null 2>&1; then PASS=$((PASS+1)); printf '  \e[32mPASS\e[0m %s\n' "$1"
  else FAIL=$((FAIL+1)); printf '  \e[31mFAIL\e[0m %s\n' "$1"; fi
}
run() { "$SHERLOCK" "$@" 2>&1; }         # sherlock output, colours off (not a tty)
mkzip() { (cd "$2" && 7z a -p"${3:-hacktheblue}" -mem=AES256 "$1" . >/dev/null); }   # mkzip <zip> <dir> [password]
get() { curl -fsSL "$1" -o "$2"; }

echo "Downloading sample artifacts..."
d=$FIX/full/C; mkdir -p "$d/Windows/System32/config" "$d/Windows/Prefetch" "$d/Users/u" "$d/Windows/System32/winevt/Logs" "$d/\$Extend"
get "$RAW/MFT/master/MFT.Test/TestFiles/xw/%24MFT" "$d/\$MFT"
get "$RAW/MFT/master/MFT.Test/TestFiles/Usn/record.usn" "$d/\$Extend/\$UsnJrnl%3A\$J"
get "$RAW/Registry/master/Registry.Test/Hives/SYSTEM" "$d/Windows/System32/config/SYSTEM"
get "$RAW/Registry/master/Registry.Test/Hives/NTUSER.DAT" "$d/Users/u/NTUSER.DAT"
get "$RAW/Prefetch/master/Prefetch.Test/TestFiles/Win10/CMD.EXE-D269B812.pf" "$d/Windows/Prefetch/CMD.EXE-D269B812.pf"
get "$SAMPLES/EVTX-ATTACK-SAMPLES/Credential%20Access/babyshark_mimikatz_powershell.evtx" "$d/Windows/System32/winevt/Logs/mimikatz.evtx"
[[ -s "$d/\$MFT" && -s "$d/Windows/System32/winevt/Logs/mimikatz.evtx" ]] || { echo "download failed"; exit 1; }
mkzip "$FIX/Full.zip" "$FIX/full"

echo; echo "1. Every artifact type parses"
out=$(run "$FIX/Full.zip"); rc=$?; O="$SHERLOCK_HOME/Full/out"
check "exit code 0"                       test $rc -eq 0
check "event logs: 4_hayabusa_all.csv has rows"  test "$(wc -l < "$O/4_hayabusa_all.csv")" -ge 2
check "event logs: 5_all_events.csv has rows"    test "$(wc -l < "$O/5_all_events.csv")" -ge 2
check "\$MFT parsed"                       test "$(wc -l < "$O/ntfs/MFT.csv")" -ge 2
check "KAPE-named USN journal parsed"     test -s "$O/ntfs/J.csv"
check "prefetch parsed"                   test -n "$(find "$O/prefetch" -name '*Output.csv')"
check "registry parsed"                   test -n "$(find "$O/registry" -name '*.csv')"
check "evidence hashed"                   test "$(wc -l < "$O/evidence.sha256")" -eq 6
check "hashes verify"                     bash -c "cd '$SHERLOCK_HOME/Full/evidence' && sha256sum -c --quiet '$O/evidence.sha256'"
check "evidence is read-only"             bash -c "! echo x 2>/dev/null >> '$SHERLOCK_HOME/Full/evidence/C/\$MFT'"

echo; echo "2. Re-running"
before=$(cat "$O/evidence.sha256")
out=$(run "$FIX/Full.zip")
check "reuses the extracted evidence"     grep -q 'already extracted' <<<"$out"
check "no MFT_2.csv pile-up"              test ! -e "$O/ntfs/MFT_2.csv"
check "evidence unchanged"                test "$before" == "$(cat "$O/evidence.sha256")"
out=$(SHERLOCK_TOOLS="$WORK/empty" run "$FIX/Full.zip"); rc=$?
check "missing tools: failure, not a stale tick"  grep -q '5_all_events.csv: no output' <<<"$out"
check "missing tools: exit code 1"        test $rc -eq 1
check "failure listed in SUMMARY.txt"     grep -q 'No output from' "$O/SUMMARY.txt"

check "SUMMARY says evidence verified"    grep -q 'verified unchanged since extraction' "$O/SUMMARY.txt"
chmod u+w "$SHERLOCK_HOME/Full/evidence/C/Windows/Prefetch/CMD.EXE-D269B812.pf"
echo tampered >> "$SHERLOCK_HOME/Full/evidence/C/Windows/Prefetch/CMD.EXE-D269B812.pf"
out=$(run "$FIX/Full.zip"); rc=$?
check "tampered evidence: detected"       grep -q 'EVIDENCE CHANGED' <<<"$out"
check "tampered evidence: exit code 1"    test $rc -eq 1

echo; echo "3. Extraction safety"
cp "$FIX/Full.zip" "$FIX/WrongPw.zip"
out=$(run "$FIX/WrongPw.zip" nope); rc=$?
check "wrong password: exit code 1"       test $rc -eq 1
check "wrong password: says so"           grep -qi 'wrong password' <<<"$out"
check "wrong password: no case left behind"  test ! -e "$SHERLOCK_HOME/WrongPw"
mkdir -p "$FIX/collide/Triage" "$FIX/inner"; echo keep > "$FIX/collide/Triage/notes.txt"; echo inner > "$FIX/inner/a.txt"
(cd "$FIX/inner" && 7z a -pinfected "$FIX/collide/Triage.zip" a.txt >/dev/null)
mkzip "$FIX/Collide.zip" "$FIX/collide"; out=$(run "$FIX/Collide.zip")
check "same-name folder next to inner zip is kept"   test -f "$SHERLOCK_HOME/Collide/evidence/Triage/notes.txt"
check "inner zip opened with 'infected'"  test -f "$SHERLOCK_HOME/Collide/evidence/Triage.zip_files/a.txt"
mkdir -p "$FIX/links/etc" "$FIX/links/var/log"; echo "sshd: Failed password" > "$FIX/links/var/log/auth.log"
ln -s /usr/share/zoneinfo/Etc/UTC "$FIX/links/etc/localtime"
(cd "$FIX/links" && 7z a -snl -phacktheblue "$FIX/Links.zip" . >/dev/null); out=$(run "$FIX/Links.zip"); rc=$?
check "outside-pointing symlink: extraction still works"  test -f "$SHERLOCK_HOME/Links/evidence/var/log/auth.log"
check "outside-pointing symlink: not created"  test ! -L "$SHERLOCK_HOME/Links/evidence/etc/localtime"
cp "$FIX/Full.zip" "$FIX/...zip"
check "zip named '...zip' refused"        bash -c "! '$SHERLOCK' '$FIX/...zip' >/dev/null 2>&1"
mkdir -p "$FIX/other"; echo x > "$FIX/other/x.txt"; mkzip "$WORK/Full.zip" "$FIX/other"
check "different zip with same name refused"  bash -c "! '$SHERLOCK' '$WORK/Full.zip' >/dev/null 2>&1"

echo; echo "4. Detection edge cases"
mkdir -p "$FIX/fakehive/config"; echo "not a hive" > "$FIX/fakehive/config/SYSTEM"; mkzip "$FIX/FakeHive.zip" "$FIX/fakehive"
out=$(run "$FIX/FakeHive.zip")
check "text file named SYSTEM is not treated as a hive"  bash -c "! grep -q Registry <<<'$out'"
mkdir -p "$FIX/upper"; cp "$d/Windows/System32/winevt/Logs/mimikatz.evtx" "$FIX/upper/SECURITY.EVTX"; mkzip "$FIX/Upper.zip" "$FIX/upper"
run "$FIX/Upper.zip" >/dev/null
check "uppercase .EVTX read by Hayabusa"  test "$(wc -l < "$SHERLOCK_HOME/Upper/out/4_hayabusa_all.csv")" -ge 2
mkdir -p "$FIX/linux/var/log"; for f in secure messages wtmp; do echo x > "$FIX/linux/var/log/$f"; done; mkzip "$FIX/Linux.zip" "$FIX/linux"
check "Linux logs (secure, messages, wtmp) counted"  bash -c "'$SHERLOCK' '$FIX/Linux.zip' | grep -q '3 Linux/text/JSON'"
mkdir -p "$FIX/seven"; (cd "$d/Windows/System32/winevt/Logs" && 7z a -pinfected "$FIX/seven/inner.7z" mimikatz.evtx >/dev/null); mkzip "$FIX/Seven.zip" "$FIX/seven"
check "inner .7z unpacked and its logs parsed"  bash -c "'$SHERLOCK' '$FIX/Seven.zip' | grep -q 'Windows event logs'"
mkdir -p "$FIX/junkpf"; head -c 4096 /dev/urandom > "$FIX/junkpf/JUNK.EXE-12345678.pf"; mkzip "$FIX/JunkPf.zip" "$FIX/junkpf"
out=$(run "$FIX/JunkPf.zip")
check "junk prefetch: console log alone is not a tick"  grep -q 'prefetch/: no output' <<<"$out"
mkdir -p "$FIX/mem"; head -c 60M /dev/urandom > "$FIX/mem/memory.raw"; mkzip "$FIX/Mem.zip" "$FIX/mem"
out=$(run "$FIX/Mem.zip"); rc=$?
check "junk memory image: failures reported, not ticked"  grep -q 'windows.info: failed' <<<"$out"
check "junk memory image: exit code 1"    test $rc -eq 1
check "junk memory image: errors kept out of results"  test -z "$(find "$SHERLOCK_HOME/Mem/out/memory" -type f 2>/dev/null)"

echo; printf 'Result: %d passed, %d failed\n' "$PASS" "$FAIL"
exit $(( FAIL > 0 ))

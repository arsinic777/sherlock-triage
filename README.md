# sherlock-triage

[![Built with Claude Code](https://img.shields.io/badge/Built_with-Claude_Code-D97757?logo=claude&logoColor=white)](https://claude.com/claude-code)
![Platform: Linux](https://img.shields.io/badge/platform-Linux-FCC624?logo=linux&logoColor=black)
![Shell: Bash](https://img.shields.io/badge/shell-bash-4EAA25?logo=gnubash&logoColor=white)
![License: MIT](https://img.shields.io/badge/license-MIT-blue)

One command for Hack The Box **Sherlocks** on Linux: give it the zip, and it unpacks the evidence, figures out what kind of evidence it is, runs the right DFIR tools, and hands you a case folder with the output already sorted.

```text
$ sherlock ~/Downloads/LogJammer.zip

==> Evidence
    ✔ extracted to ~/sherlocks/LogJammer/evidence (read-only)

==> Windows event logs (5 .evtx)
    ✔ 1_eid_metrics.txt      Event ID counts; rare IDs are leads
    ✔ 2_logon_summary.txt    logons per user, success and failure
    ✔ 3_hayabusa_HIGH.csv    high + critical Sigma hits; start here
    ✔ 4_hayabusa_all.csv     every Sigma hit
    ✔ 5_all_events.csv       every event, parsed (EvtxECmd)

==> Done
    ✔ case folder: ~/sherlocks/LogJammer
```

## Why I built it

Sherlocks come as password-protected zips full of Windows artifacts, and every one starts with the same chores: unzip, work out what's in there, remember which tool reads which artifact, run them all with the right flags. This does the chores so the time goes into the actual investigation.

## What it handles

| Evidence | Tool | Output |
|---|---|---|
| Windows event logs (`.evtx`) | [Hayabusa](https://github.com/Yamato-Security/hayabusa) + [EvtxECmd](https://github.com/EricZimmerman/evtx) | Event ID metrics, logon summary, Sigma timeline (high-only and full), every event parsed to CSV |
| E01 / VHDX disk images | Hayabusa (reads the logs inside the image) | Sigma timeline |
| `$MFT`, `$J`, `$LogFile` | [MFTECmd](https://github.com/EricZimmerman/MFTECmd) | CSV |
| Prefetch (`.pf`) | [PECmd](https://github.com/EricZimmerman/PECmd) | CSV |
| Registry hives | [RECmd](https://github.com/EricZimmerman/RECmd) + Kroll batch file | CSV |
| Windows memory dumps over 50 MB (`.raw`, `.mem`, `.vmem`, `.dmp`) | [Volatility 3](https://github.com/volatilityfoundation/volatility3) | info, pstree, cmdline, netscan, malfind |
| pcaps, text logs | not processed | counted in the summary |

Evidence is extracted read-only so it can't be changed by accident, and every run writes a `SUMMARY.txt` listing what was found and where the output went.

Every step checks that its tool really wrote output before it prints a ✔. Anything that failed shows a `!`, is counted at the end, and makes the command exit non-zero.

## Tested

Tested by hand (there's no automated test suite yet):

- **Real Sherlock:** event logs from a retired HTB Sherlock.
- **Real Windows artifacts** from the tools' own test suites: `.evtx` attack samples, `$MFT`, a USN journal, Windows 10 prefetch, and SAM / SYSTEM / NTUSER.DAT hives.
- **Clean install** on a fresh Ubuntu 24.04 container, run twice to check that re-running is safe.
- **Edge cases:** wrong password, interrupted extraction, nested zips (including the `infected` password), files that only look like hives, filenames with spaces, relative paths.
- **Not yet tested on real data:** memory dumps and E01/VHDX images. They're wired up and fail cleanly, but haven't been run against a real image.

## Requirements

- Linux (tested on Ubuntu-based distros), x86_64
- Bash, Python 3, `sudo` for the one apt step
- About 500 MB of disk for the tools

## Install

```bash
git clone https://github.com/arsinic777/sherlock-triage.git
cd sherlock-triage
./install.sh
```

`install.sh` puts everything in your home folder: Hayabusa and Eric Zimmerman's tools in `~/tools`, the .NET 10 runtime in `~/.dotnet`, Volatility 3 through pipx, and a `sherlock` link in `~/.local/bin`.

## Usage

```bash
sherlock <file.zip>               # password defaults to hacktheblue
sherlock <file.zip> <password>
sherlock --help
```

Change where things live with environment variables:

| Variable | Default | What it is |
|---|---|---|
| `SHERLOCK_HOME` | `~/sherlocks` | where case folders are created |
| `SHERLOCK_TOOLS` | `~/tools` | where `install.sh` put the tools |

## Case folder layout

```text
~/sherlocks/<name>/
├── evidence/          read-only copy of the zip's contents
└── out/
    ├── SUMMARY.txt    what was found, what ran, file types
    ├── 1_..5_*        event log results, in reading order
    ├── ntfs/  prefetch/  registry/  memory/
    └── logs/          tool output, for when something fails
```

**Suggested workflow for event logs:** read `1_eid_metrics.txt` for rare Event IDs, open `3_hayabusa_HIGH.csv` and note the time of the first bad event, then open `5_all_events.csv` sorted by time and read around it.

## Credits

All the forensic heavy lifting is done by [Hayabusa](https://github.com/Yamato-Security/hayabusa) (Yamato Security), [Eric Zimmerman's tools](https://ericzimmerman.github.io/), and [Volatility 3](https://github.com/volatilityfoundation/volatility3). This project just wires them together.

## License

[MIT](LICENSE)

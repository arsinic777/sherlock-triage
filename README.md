# Linux Sherlock Kit

[![Built with Claude Code](https://img.shields.io/badge/Built_with-Claude_Code-D97757?logo=claude&logoColor=white)](https://claude.com/claude-code)
![Platform: Linux](https://img.shields.io/badge/runs_on-Linux-FCC624?logo=linux&logoColor=black)
![Shell: Bash](https://img.shields.io/badge/shell-bash-4EAA25?logo=gnubash&logoColor=white)
![License: MIT](https://img.shields.io/badge/license-MIT-blue)

One command to triage Hack The Box **Sherlocks** from a Linux analysis machine. Give it the zip, and it extracts the evidence read-only, hashes it, works out which **Windows artifacts** are inside, runs the matching DFIR tools (Hayabusa, Eric Zimmerman's tools, Volatility 3), and hands you a case folder with the results in reading order.

It doesn't solve the Sherlock. It does the setup, so the time goes into the analysis.

A real run on sample artifacts (from the parsers' own public test suites):

```text
$ sherlock Example.zip
  v1.2.0  ·  case: Example

==> Evidence
    ✔ extracted to ~/sherlocks/Example/evidence (read-only)
    ✔ evidence.sha256        evidence matches its SHA-256 baseline from extraction

==> Windows event logs (3 .evtx)
    ✔ 1_eid_metrics.txt      Event ID counts; rare IDs are leads
    ✔ 2_logon_summary.txt    logons per user, success and failure
    ✔ 3_hayabusa_HIGH.csv    high + critical detections; start here
    ✔ 4_hayabusa_all.csv     every detection, all levels
    ✔ 5_all_events.csv       every event, parsed (EvtxECmd)

==> NTFS: $UsnJrnl%3A$J
    ✔ ntfs/J.csv

==> NTFS: $MFT
    ✔ ntfs/MFT.csv

==> Prefetch (5 .pf)
    ✔ prefetch/   what ran, when, how often

==> Registry (3 hives)
    ✔ registry/   run keys, services, UserAssist, shellbags...

==> Done
    ✔ case folder: ~/sherlocks/Example
    ✔ summary:     ~/sherlocks/Example/out/SUMMARY.txt
```

## Why I built it

Most Sherlocks come as password-protected zips of Windows artifacts, and each one starts with the same chores: unzip, work out what's in there, remember which tool reads which artifact, and run them all with the right flags. This does the chores the same way every time.

## What it handles

| Evidence | Tool | Output |
|---|---|---|
| Windows event logs (`.evtx`, any case) | [Hayabusa](https://github.com/Yamato-Security/hayabusa) + [EvtxECmd](https://github.com/EricZimmerman/evtx) | Event ID counts, logon summary, timeline of Hayabusa/Sigma rule detections (high and critical only, and all levels), every event parsed to CSV with EvtxECmd's maps |
| E01 / VHDX disk images | Hayabusa `--e01` / `--vhdx` | Detection timeline from the event logs inside the image (nothing else in the image is parsed) |
| `$MFT`, `$J` (incl. KAPE's `$UsnJrnl%3A$J`), `$LogFile` | [MFTECmd](https://github.com/EricZimmerman/MFTECmd) | CSV; the USN journal gets full paths when a `$MFT` is present |
| Prefetch (`.pf`) | [PECmd](https://github.com/EricZimmerman/PECmd) | CSV and timeline |
| Registry hives (SYSTEM, SOFTWARE, SAM, SECURITY, NTUSER.DAT, UsrClass.dat, Amcache.hve) | [RECmd](https://github.com/EricZimmerman/RECmd) + Kroll batch file | CSV per artifact |
| Windows memory images over 50 MB (`.raw`, `.mem`, `.vmem`, `.dmp`) | [Volatility 3](https://github.com/volatilityfoundation/volatility3) | `windows.info`, `pstree`, `cmdline`, `netscan`, `malfind` |
| pcaps, Linux and text logs | none | counted in the summary, left for manual analysis |

All timestamps in the output are UTC.

## Design notes

- **Evidence is protected, and its integrity is checked.** The zip is extracted once into `evidence/` and write permission is removed. The SHA-256 of the zip and of every evidence file is recorded right after extraction, and every later run re-checks the evidence against that baseline and fails loudly if anything changed or was added. Each run starts with a fresh `out/` folder; nothing ever writes to `evidence/`.
- **A tick means real output.** A tool can exit 0 and write nothing. A step only gets a ✔ when its output exists and, for CSVs, has at least one data row (a tool's own console log doesn't count). Anything else is shown as `!`, listed in `SUMMARY.txt`, and makes the command exit 1. A clean result, such as no high-severity detections, counts as a success.
- **Evidence is detected by content where it matters.** A file named `SYSTEM` is only sent to RECmd if it starts with the `regf` hive signature.
- **Archives are handled defensively.** Inner `.zip` / `.7z` / `.rar` files are unpacked into new folders, so existing evidence is never overwritten, and the common malware-sample password `infected` is tried too. Symlinks that point outside the case are refused by 7-Zip and reported, not followed.
- **Tool quirks are handled in one place.** Hayabusa runs from its own folder (it finds its rules relative to where it runs) and only matches lowercase `.evtx` by default, so the wrapper fixes both. Volatility prints its errors to stdout, so failed plugin output is moved to `logs/` instead of looking like a result.
- **Safe to re-run.** A finished extraction is reused only if the zip's hash matches; an interrupted one is redone; two runs on the same case can't overlap.

## Tested

- **Automated:** `tests/run-tests.sh` builds test zips (real artifacts from the parsers' public test suites, plus edge cases) and runs 36 checks: every artifact type, re-runs, evidence tampering, wrong passwords, inner-zip name collisions, outside-pointing symlinks, fake hives, junk prefetch, uppercase `.EVTX`, Linux logs, inner `.7z`, and junk memory images.
- **Real data:** a real HTB Sherlock's event logs, and a clean-log case with no high-severity detections.
- **Clean install** on a fresh Ubuntu 24.04 container, run twice to check that re-installing is safe.
- **Reviewed:** two independent code reviews before release. Every bug they confirmed was fixed; most have an automated test, and the rest (clean-log result, missing Volatility, overlapping runs) were checked by hand.

## Limitations

- **Windows artifacts only.** Linux logs, pcaps and JSON are counted, not parsed, and only Windows memory plugins run.
- **Not built for real casework.** Hashes are recorded, but there is no chain-of-custody record or write blocker. It's meant for practice labs.
- **Detection is mostly by file name.** Renamed artifacts are missed, and any `.dmp` over 50 MB is treated as a memory image, including large crash dumps.
- **Not yet tested on real data:** memory images, E01/VHDX images and `$LogFile`. They're wired up, but haven't been run against real evidence (only a junk memory image is tested, and it fails cleanly).
- **Registry hives are parsed without their transaction logs** (RECmd `--nl`), so a hive that wasn't cleanly saved may be missing its most recent changes.
- **Not covered:** LNK files, jump lists, SRUM, browser history.
- `install.sh` installs the latest release of each tool. Hayabusa's download is checked against the SHA-256 GitHub publishes for it (this catches a corrupted or altered download, not a compromised release); the rules update and the other tools come over HTTPS from their official sources without a separate checksum.

## Requirements

- Debian or Ubuntu on x86_64 (`install.sh` uses apt; tested on Ubuntu 24.04)
- Bash, Python 3, and `sudo` for the one apt step
- Internet access during install, and the first time a memory image is analysed (Volatility downloads Windows symbols)
- Under 500 MB of disk for the tools

## Install

```bash
git clone https://github.com/arsinic777/linux-sherlock-kit.git
cd linux-sherlock-kit
./install.sh
```

Apart from a few apt packages (`p7zip-full curl unzip pipx libicu-dev`), `install.sh` installs into your home folder: Hayabusa (with updated rules) and Eric Zimmerman's EvtxECmd, MFTECmd, PECmd and RECmd in `~/tools`, the .NET 10 runtime in `~/.dotnet`, Volatility 3 through pipx, and a `sherlock` link in `~/.local/bin` that points back to this folder, so keep the clone where it is. Running it again updates everything.

## Usage

```bash
sherlock <file.zip>               # password defaults to hacktheblue
sherlock <file.zip> <password>
sherlock --help
tests/run-tests.sh                # run the test suite
```

| Variable | Default | What it is |
|---|---|---|
| `SHERLOCK_HOME` | `~/sherlocks` | where case folders are created |
| `SHERLOCK_TOOLS` | `~/tools` | where `install.sh` put the tools |

## Case folder layout

```text
~/sherlocks/<name>/
├── evidence/              read-only copy of the zip's contents
└── out/
    ├── SUMMARY.txt        what was found, what ran, what failed, zip hash
    ├── evidence.sha256    SHA-256 baseline of every evidence file, re-checked each run
    ├── 1_..5_*            event log results, in reading order
    ├── image_*_timeline.csv   disk-image results (E01 / VHDX)
    ├── ntfs/  prefetch/  registry/  memory/
    └── logs/              tool output and errors
```

**Suggested workflow for event logs:** read `1_eid_metrics.txt` for rare Event IDs, open `3_hayabusa_HIGH.csv` and note the time of the first bad event, then open `5_all_events.csv` sorted by time and read around it.

## Credits

All the forensic parsing is done by [Hayabusa](https://github.com/Yamato-Security/hayabusa) (Yamato Security), [Eric Zimmerman's tools](https://ericzimmerman.github.io/) and [Volatility 3](https://github.com/volatilityfoundation/volatility3). This project handles extraction, evidence detection, hashing, run order and failure checking around them.

## Third-party licenses

This repo contains only its own scripts. `install.sh` downloads each tool from its official source at install time, and none of their code is redistributed here.

| Component | License |
|---|---|
| Eric Zimmerman's tools (EvtxECmd, MFTECmd, PECmd, RECmd) | MIT |
| Hayabusa | Reciprocal Public License 1.5 |
| Hayabusa and Sigma detection rules | Detection Rule License 1.1 |
| Volatility 3 | Volatility Software License 1.0 |
| .NET runtime (via Microsoft's `dotnet-install.sh`) | MIT |

## License

[MIT](LICENSE), covering this repo's own scripts only.

# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

disk-check is a single-file Python CLI tool that detects counterfeit USB drives reporting fake capacity. No external dependencies — stdlib only.

## Commands

```bash
python3 disk_check.py                          # List external USB drives
python3 disk_check.py --scan /dev/disk2        # Non-destructive read-only scan
python3 disk_check.py --scan disk2 --destructive  # Destructive write+verify (erases data)
python3 disk_check.py --reformat /dev/disk2    # Reformat with FAT32/exFAT

# Raw device access requires root:
sudo python3 disk_check.py --scan disk2
```

## Architecture

Single file `disk_check.py` with these logical sections:

- **Disk Discovery & Safety**: Uses `diskutil info -plist` to enumerate disks. Only allows external USB drives (`Internal=No`, `BusProtocol=USB`, `Removable/Ejectable=Yes`). Hard-blocks disk0.
- **Non-Destructive Mode**: Reads sectors at exponential offsets via `/dev/rdiskN`, checks for all-zero sectors, wrap-around patterns, and read failures.
- **Destructive Mode**: Writes SHA256-based unique patterns at exponential offsets, reads back to verify, binary searches for the exact real capacity boundary.
- **Reformat**: Suggests FAT32 (<=32GB) or exFAT (>32GB) and runs `diskutil eraseDisk`.

## Safety Invariants

- Never operate on internal disks — always validate via `diskutil info -plist`
- Never operate on disk0
- Destructive mode and reformat require typing "YES"
- All raw I/O uses `/dev/rdiskN` (macOS unbuffered character device)

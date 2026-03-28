# disk-check

A macOS command-line tool that detects counterfeit USB flash drives and SSDs that report a fake capacity.

## The Problem

Many cheap USB drives (commonly sold online) use modified firmware to report a much larger capacity than they actually have. A 32 GB drive might claim to be 2 TB or even 16 TB. macOS Disk Utility trusts the reported size, so it looks legitimate — until you try to store more data than the drive can actually hold, at which point files silently become corrupted.

## How It Works

disk-check verifies the real usable capacity of a USB drive by testing whether data can actually be written and read back at various positions across the claimed size.

**Non-destructive mode** (read-only): Reads sectors at exponentially-spaced offsets and checks for suspicious patterns — all-zero regions, identical data at different offsets (wrap-around), and read errors. Fast but heuristic-based; can miss some fakes.

**Destructive mode** (write + verify): Writes unique SHA256-based patterns at positions across the disk, then reads them all back. Fake drives will show data corruption or wrap-around past their real capacity. A binary search then pinpoints the exact boundary. This is the definitive test but **erases all data on the drive**.

## Requirements

- macOS (uses `diskutil` for disk discovery and safety checks)
- Python 3.6+
- No external dependencies (stdlib only)
- `sudo` for raw device access

## Usage

```bash
# List connected external USB drives
python3 disk_check.py

# Non-destructive scan (read-only, safe but less reliable)
sudo python3 disk_check.py --scan /dev/disk2

# Destructive scan (definitive test, erases all data)
sudo python3 disk_check.py --scan /dev/disk2 --destructive

# Reformat a fake drive at its real capacity
sudo python3 disk_check.py --reformat /dev/disk2
```

You can also use just the disk identifier without the `/dev/` prefix:

```bash
sudo python3 disk_check.py --scan disk2
```

## Example Output

### Listing drives

```
disk-check — Fake USB Drive Detector

External USB drives:

  /dev/disk2  ProductCode                         1.9 TB  (USB)
```

### Fake drive detected (destructive mode)

```
disk-check — Fake USB Drive Detector

Target disk:
  Identifier:  disk2
  Name:        ProductCode
  Claimed:     1.9 TB
  Bus:         USB
  Mode:        DESTRUCTIVE

DESTRUCTIVE TEST — ALL DATA ON disk2 WILL BE ERASED

Phase 1/2: Writing test patterns...
Phase 2/2: Verifying patterns...

Results:

  Verified OK:   6/42
  Failed:        36/42

FAKE DRIVE DETECTED!

  Claimed capacity:  1.9 TB
  Last verified OK:  32.0 MB
  First failure:     64.0 MB

  Estimated real capacity: 59.5 MB

This drive is only 3.1% of its claimed size

Recommended filesystem: FAT32
Recommended volume size: 59.5 MB
```

## Safety

disk-check will **never** operate on internal macOS disks. It validates every target through `diskutil` and enforces all of the following:

- Disk must not be internal (`Internal = No`)
- Disk must be removable or ejectable
- Bus protocol must be USB
- Disk must not be a virtual disk or disk image
- `/dev/disk0` (boot drive) is always hard-blocked
- Destructive mode and reformat require typing `YES` to confirm

## Reformatting Fake Drives

When a fake drive is detected, disk-check suggests reformatting with a partition sized to the **real** capacity:

- **FAT32** for drives with real capacity <= 32 GB
- **exFAT** for drives with real capacity > 32 GB

The reformat creates a correctly-sized partition and leaves the fake remaining space as unformatted free space, so the drive becomes usable at its actual capacity.

## License

MIT

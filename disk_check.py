#!/usr/bin/env python3
"""
disk_check — Fake USB Drive Detector

Detects counterfeit USB drives that report a larger capacity than they actually have.
Supports non-destructive (read-only) and destructive (write+verify) testing modes.
Only operates on external USB drives — refuses to touch internal macOS disks.
"""

import argparse
import hashlib
import os
import plistlib
import struct
import subprocess
import sys
import time

BLOCK_SIZE = 4096
MIN_OFFSET = 1 * 1024 * 1024  # 1 MB


# ─── Colors ───────────────────────────────────────────────────────────────────

class C:
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RESET = "\033[0m"


def warn(msg):
    print(f"{C.YELLOW}⚠  {msg}{C.RESET}")


def error(msg):
    print(f"{C.RED}✖  {msg}{C.RESET}")


def success(msg):
    print(f"{C.GREEN}✔  {msg}{C.RESET}")


def info(msg):
    print(f"{C.BLUE}ℹ  {msg}{C.RESET}")


def human_size(n):
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"


# ─── Disk Discovery & Safety ─────────────────────────────────────────────────

def run_diskutil(*args):
    result = subprocess.run(
        ["diskutil"] + list(args),
        capture_output=True,
    )
    if result.returncode != 0:
        raise RuntimeError(f"diskutil {' '.join(args)} failed: {result.stderr.decode()}")
    return result.stdout


def get_disk_info(disk_id):
    """Get diskutil info as a dict for a given disk identifier (e.g. disk2)."""
    raw = run_diskutil("info", "-plist", disk_id)
    return plistlib.loads(raw)


def get_all_disks():
    """Return list of whole-disk identifiers (e.g. ['disk0', 'disk1', 'disk2'])."""
    raw = run_diskutil("list", "-plist")
    data = plistlib.loads(raw)
    return data.get("WholeDisks", [])


def is_external_usb(info_dict):
    """Check if a disk is an external USB drive based on diskutil info."""
    # Must not be internal
    if info_dict.get("Internal", True):
        return False

    # Must be removable or ejectable
    if not (info_dict.get("RemovableMedia", False) or
            info_dict.get("Ejectable", False) or
            info_dict.get("Removable", False)):
        return False

    # Must be USB protocol
    bus = info_dict.get("BusProtocol", "").upper()
    if "USB" not in bus:
        return False

    # Must not be a disk image
    if info_dict.get("VirtualOrPhysical", "") == "Virtual":
        return False

    return True


def list_external_usb_disks():
    """Enumerate all external USB disks with their info."""
    disks = []
    for disk_id in get_all_disks():
        try:
            di = get_disk_info(disk_id)
        except RuntimeError:
            continue
        if is_external_usb(di):
            disks.append({
                "id": disk_id,
                "name": di.get("MediaName", "Unknown"),
                "size": di.get("TotalSize", di.get("Size", 0)),
                "bus": di.get("BusProtocol", "Unknown"),
                "device": di.get("DeviceNode", f"/dev/{disk_id}"),
                "info": di,
            })
    return disks


def validate_target(disk_id):
    """Validate that a disk is a safe target. Returns (info_dict, error_message)."""
    # Normalize: accept /dev/diskN, /dev/rdiskN, or just diskN
    clean = disk_id.replace("/dev/", "").replace("r", "", 1) if "rdisk" in disk_id else disk_id.replace("/dev/", "")

    # Never allow disk0
    if clean == "disk0":
        return None, "Refusing to operate on disk0 (boot drive)"

    try:
        di = get_disk_info(clean)
    except RuntimeError as e:
        return None, f"Cannot get info for {clean}: {e}"

    if not is_external_usb(di):
        reasons = []
        if di.get("Internal", True):
            reasons.append("disk is internal")
        bus = di.get("BusProtocol", "")
        if "USB" not in bus.upper():
            reasons.append(f"bus protocol is '{bus}', not USB")
        if di.get("VirtualOrPhysical", "") == "Virtual":
            reasons.append("disk is virtual/disk image")
        reason_str = "; ".join(reasons) if reasons else "does not meet external USB criteria"
        return None, f"Refusing to operate on {clean}: {reason_str}"

    di["_clean_id"] = clean
    return di, None


def get_raw_device(disk_id):
    """Return the raw device path for a disk identifier."""
    clean = disk_id.replace("/dev/", "").replace("r", "", 1) if "rdisk" in disk_id else disk_id.replace("/dev/", "")
    return f"/dev/rdisk{clean.replace('disk', '')}"


# ─── Pattern Generation ──────────────────────────────────────────────────────

def make_pattern(offset):
    """Generate a unique, verifiable 4096-byte pattern for a given byte offset."""
    seed = struct.pack(">Q", offset)
    h = hashlib.sha256(seed).digest()
    # Repeat the hash to fill BLOCK_SIZE
    reps = BLOCK_SIZE // len(h) + 1
    return (h * reps)[:BLOCK_SIZE]


# ─── Test Offsets ─────────────────────────────────────────────────────────────

def generate_test_offsets(total_size):
    """Generate exponentially-spaced test offsets across the disk."""
    offsets = []
    offset = MIN_OFFSET
    while offset < total_size - BLOCK_SIZE:
        offsets.append(offset)
        offset *= 2
    # Always test near the end
    end_offset = total_size - BLOCK_SIZE
    if end_offset > 0 and (not offsets or offsets[-1] != end_offset):
        offsets.append(end_offset)
    return offsets


# ─── Non-Destructive Verification ────────────────────────────────────────────

def verify_nondestructive(disk_info):
    """
    Non-destructive (read-only) scan.
    Reads sectors at various offsets and checks for suspicious patterns.
    """
    clean_id = disk_info["_clean_id"]
    raw_dev = get_raw_device(clean_id)
    total_size = disk_info.get("TotalSize", disk_info.get("Size", 0))

    if total_size == 0:
        error("Cannot determine disk size")
        return

    info(f"Non-destructive scan of {clean_id} ({human_size(total_size)})")
    info(f"Reading from {raw_dev}")
    print()

    offsets = generate_test_offsets(total_size)
    info(f"Testing {len(offsets)} positions across the disk...")
    print()

    # First, unmount all volumes on the disk so we can access the raw device
    subprocess.run(["diskutil", "unmountDisk", clean_id],
                   capture_output=True)

    try:
        fd = os.open(raw_dev, os.O_RDONLY)
    except PermissionError:
        error("Permission denied. Run with sudo:")
        error(f"  sudo python3 {sys.argv[0]} --scan /dev/{clean_id}")
        return
    except OSError as e:
        error(f"Cannot open {raw_dev}: {e}")
        return

    results = []
    all_zero_count = 0
    read_error_count = 0
    first_failure_offset = None

    try:
        for i, offset in enumerate(offsets):
            pct = (i + 1) / len(offsets) * 100
            print(f"\r  [{pct:5.1f}%] Reading at offset {human_size(offset)}...", end="", flush=True)

            try:
                data = os.pread(fd, BLOCK_SIZE, offset)
                if len(data) < BLOCK_SIZE:
                    results.append(("short_read", offset, len(data)))
                    if first_failure_offset is None:
                        first_failure_offset = offset
                elif data == b'\x00' * BLOCK_SIZE:
                    all_zero_count += 1
                    results.append(("zeros", offset, None))
                else:
                    results.append(("ok", offset, data[:32]))
            except OSError as e:
                read_error_count += 1
                results.append(("error", offset, str(e)))
                if first_failure_offset is None:
                    first_failure_offset = offset
    finally:
        os.close(fd)

    print("\r" + " " * 60 + "\r", end="")

    # Analyze results
    print(f"{C.BOLD}Results:{C.RESET}")
    print()

    total_tests = len(results)
    ok_count = sum(1 for r in results if r[0] == "ok")
    zero_count = sum(1 for r in results if r[0] == "zeros")
    short_count = sum(1 for r in results if r[0] == "short_read")
    err_count = sum(1 for r in results if r[0] == "error")

    print(f"  Readable sectors:     {ok_count}/{total_tests}")
    print(f"  All-zero sectors:     {zero_count}/{total_tests}")
    print(f"  Short/failed reads:   {short_count}/{total_tests}")
    print(f"  Read errors:          {err_count}/{total_tests}")
    print()

    # Check for wrap-around: compare data at different offsets
    data_by_offset = {r[1]: r[2] for r in results if r[0] == "ok"}
    wrap_detected = False
    for i, (off_a, data_a) in enumerate(data_by_offset.items()):
        for off_b, data_b in list(data_by_offset.items())[i + 1:]:
            if off_a != off_b and data_a == data_b:
                warn(f"Identical data at {human_size(off_a)} and {human_size(off_b)} — possible wrap-around!")
                wrap_detected = True

    if err_count > 0 or short_count > 0:
        error(f"SUSPICIOUS: {err_count + short_count} read failures detected")
        if first_failure_offset is not None:
            warn(f"First failure at offset {human_size(first_failure_offset)}")
            warn(f"Estimated real capacity: ~{human_size(first_failure_offset)}")
            suggest_reformat(first_failure_offset, clean_id)
    elif wrap_detected:
        error("SUSPICIOUS: Data wrap-around detected — this drive may be fake!")
        warn("Run with --destructive for a definitive test")
    elif zero_count > total_tests * 0.5:
        warn(f"Many all-zero sectors ({zero_count}/{total_tests}) — possibly unused or fake")
        warn("Run with --destructive for a definitive test")
    else:
        success("No obvious issues detected in read-only scan")
        info("Note: Non-destructive scan cannot catch all fakes")
        info("Run with --destructive for a definitive test (WARNING: erases data)")


# ─── Destructive Verification ────────────────────────────────────────────────

def verify_destructive(disk_info):
    """
    Destructive write+verify test.
    Writes unique patterns, reads them back, and finds the real capacity.
    """
    clean_id = disk_info["_clean_id"]
    raw_dev = get_raw_device(clean_id)
    total_size = disk_info.get("TotalSize", disk_info.get("Size", 0))

    if total_size == 0:
        error("Cannot determine disk size")
        return

    print()
    error(f"{C.BOLD}DESTRUCTIVE TEST — ALL DATA ON {clean_id} WILL BE ERASED{C.RESET}")
    print()
    print(f"  Disk:     {clean_id}")
    print(f"  Name:     {disk_info.get('MediaName', 'Unknown')}")
    print(f"  Claimed:  {human_size(total_size)}")
    print()

    confirm = input(f"{C.YELLOW}Type YES to confirm destruction of all data: {C.RESET}")
    if confirm.strip() != "YES":
        info("Aborted")
        return

    offsets = generate_test_offsets(total_size)
    info(f"Testing {len(offsets)} positions across the disk...")
    print()

    # Unmount all volumes
    subprocess.run(["diskutil", "unmountDisk", clean_id], capture_output=True)

    try:
        fd = os.open(raw_dev, os.O_RDWR)
    except PermissionError:
        error("Permission denied. Run with sudo:")
        error(f"  sudo python3 {sys.argv[0]} --scan /dev/{clean_id} --destructive")
        return
    except OSError as e:
        error(f"Cannot open {raw_dev}: {e}")
        return

    try:
        # Phase 1: Write patterns
        info("Phase 1/2: Writing test patterns...")
        write_errors = []
        for i, offset in enumerate(offsets):
            pct = (i + 1) / len(offsets) * 100
            print(f"\r  [{pct:5.1f}%] Writing at {human_size(offset)}...", end="", flush=True)
            pattern = make_pattern(offset)
            try:
                written = os.pwrite(fd, pattern, offset)
                if written != BLOCK_SIZE:
                    write_errors.append((offset, f"short write: {written}"))
            except OSError as e:
                write_errors.append((offset, str(e)))
        print("\r" + " " * 60 + "\r", end="")

        if write_errors:
            warn(f"{len(write_errors)} write errors encountered")

        # Sync to ensure data is flushed to disk
        info("Syncing writes to disk...")
        os.fsync(fd)
        time.sleep(1)

        # Phase 2: Read back and verify
        info("Phase 2/2: Verifying patterns...")
        last_good_offset = 0
        first_bad_offset = None
        verify_results = []

        for i, offset in enumerate(offsets):
            pct = (i + 1) / len(offsets) * 100
            print(f"\r  [{pct:5.1f}%] Verifying at {human_size(offset)}...", end="", flush=True)

            expected = make_pattern(offset)
            try:
                actual = os.pread(fd, BLOCK_SIZE, offset)
                if actual == expected:
                    verify_results.append(("ok", offset))
                    last_good_offset = offset
                else:
                    verify_results.append(("mismatch", offset))
                    if first_bad_offset is None:
                        first_bad_offset = offset
            except OSError as e:
                verify_results.append(("error", offset))
                if first_bad_offset is None:
                    first_bad_offset = offset

        print("\r" + " " * 60 + "\r", end="")

        # Analyze
        ok_count = sum(1 for r in verify_results if r[0] == "ok")
        bad_count = sum(1 for r in verify_results if r[0] != "ok")

        print()
        print(f"{C.BOLD}Results:{C.RESET}")
        print()
        print(f"  Verified OK:   {ok_count}/{len(verify_results)}")
        print(f"  Failed:        {bad_count}/{len(verify_results)}")
        print()

        if bad_count == 0:
            success(f"All {ok_count} test positions verified successfully!")
            success(f"Claimed capacity of {human_size(total_size)} appears genuine")
        else:
            error("FAKE DRIVE DETECTED!")
            print()
            print(f"  Claimed capacity:  {human_size(total_size)}")
            print(f"  Last verified OK:  {human_size(last_good_offset)}")
            print(f"  First failure:     {human_size(first_bad_offset)}")
            print()

            # Binary search for exact boundary
            real_capacity = binary_search_capacity(fd, last_good_offset, first_bad_offset)
            print(f"  {C.BOLD}Estimated real capacity: {human_size(real_capacity)}{C.RESET}")
            print()

            ratio = real_capacity / total_size * 100
            warn(f"This drive is only {ratio:.1f}% of its claimed size")
            suggest_reformat(real_capacity, clean_id)
    finally:
        os.close(fd)


def binary_search_capacity(fd, low, high):
    """Binary search between last good and first bad offset to find real capacity."""
    info("Narrowing down real capacity with binary search...")

    iterations = 0
    max_iterations = 30  # More than enough for any realistic size

    while high - low > BLOCK_SIZE * 2 and iterations < max_iterations:
        mid = ((low + high) // 2) & ~(BLOCK_SIZE - 1)  # Align to block
        if mid == low or mid == high:
            break

        pattern = make_pattern(mid)
        try:
            os.pwrite(fd, pattern, mid)
            os.fsync(fd)
            actual = os.pread(fd, BLOCK_SIZE, mid)
            if actual == pattern:
                low = mid
            else:
                high = mid
        except OSError:
            high = mid

        iterations += 1
        print(f"\r  Searching... {human_size(low)} — {human_size(high)}", end="", flush=True)

    print("\r" + " " * 60 + "\r", end="")
    return low


# ─── Reformat ────────────────────────────────────────────────────────────────

def recommend_fat_type(size_bytes):
    """Recommend FAT32 for ≤32GB, exFAT for larger."""
    if size_bytes <= 32 * 1024 * 1024 * 1024:
        return "FAT32", "MS-DOS (FAT32)"
    else:
        return "ExFAT", "ExFAT"


def suggest_reformat(real_capacity, disk_id):
    """Print reformat suggestion with correct size."""
    fat_type, fat_label = recommend_fat_type(real_capacity)
    size_mb = int(real_capacity / (1024 * 1024))
    size_spec = f"{size_mb}M"
    print()
    info(f"Recommended filesystem: {fat_type}")
    info(f"Recommended volume size: {human_size(real_capacity)}")
    info("To reformat this drive at its real capacity, run:")
    print(f"  sudo python3 {sys.argv[0]} --reformat /dev/{disk_id}")
    print()
    info(f"Or manually via Disk Utility / diskutil:")
    print(f"  diskutil partitionDisk /dev/{disk_id} 2 MBR {fat_type} USB {size_spec} \"Free Space\" \"%noformat%\" R")


def do_reformat(disk_info, size_override=None):
    """Reformat a disk with the appropriate FAT filesystem."""
    clean_id = disk_info["_clean_id"]
    total_size = size_override or disk_info.get("TotalSize", disk_info.get("Size", 0))
    fat_type, fat_label = recommend_fat_type(total_size)

    print()
    print(f"  Disk:        {clean_id}")
    print(f"  Name:        {disk_info.get('MediaName', 'Unknown')}")
    print(f"  Size:        {human_size(total_size)}")
    print(f"  Filesystem:  {fat_type}")
    print(f"  Label:       USB")
    print()
    warn("This will erase ALL data on the drive!")
    confirm = input(f"{C.YELLOW}Type YES to reformat: {C.RESET}")
    if confirm.strip() != "YES":
        info("Aborted")
        return

    size_mb = int(total_size / (1024 * 1024))
    size_spec = f"{size_mb}M"
    info(f"Partitioning {clean_id} as {fat_type} ({human_size(total_size)})...")
    result = subprocess.run(
        ["diskutil", "partitionDisk", f"/dev/{clean_id}", "2", "MBR",
         fat_type, "USB", size_spec,
         "Free Space", "%noformat%", "R"],
        capture_output=True,
        text=True,
    )
    if result.returncode == 0:
        success(f"Drive reformatted as {fat_type}")
        print(result.stdout)
    else:
        error("Reformat failed:")
        print(result.stderr)


# ─── CLI ──────────────────────────────────────────────────────────────────────

def cmd_list():
    """List external USB drives."""
    disks = list_external_usb_disks()
    if not disks:
        info("No external USB drives found")
        return

    print(f"\n{C.BOLD}External USB drives:{C.RESET}\n")
    for d in disks:
        print(f"  /dev/{d['id']}  {d['name']:<30s}  {human_size(d['size']):>10s}  ({d['bus']})")
    print()


def cmd_scan(disk_id, destructive=False):
    """Scan a disk for fake capacity."""
    disk_info, err = validate_target(disk_id)
    if err:
        error(err)
        sys.exit(1)

    clean_id = disk_info["_clean_id"]
    total_size = disk_info.get("TotalSize", disk_info.get("Size", 0))

    print()
    print(f"{C.BOLD}Target disk:{C.RESET}")
    print(f"  Identifier:  {clean_id}")
    print(f"  Name:        {disk_info.get('MediaName', 'Unknown')}")
    print(f"  Claimed:     {human_size(total_size)}")
    print(f"  Bus:         {disk_info.get('BusProtocol', 'Unknown')}")
    print(f"  Mode:        {'DESTRUCTIVE' if destructive else 'Non-destructive (read-only)'}")
    print()

    if destructive:
        verify_destructive(disk_info)
    else:
        verify_nondestructive(disk_info)


def cmd_reformat(disk_id):
    """Reformat a disk."""
    disk_info, err = validate_target(disk_id)
    if err:
        error(err)
        sys.exit(1)

    do_reformat(disk_info)


def main():
    parser = argparse.ArgumentParser(
        description="Detect fake USB drives that lie about their capacity",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  %(prog)s                          List external USB drives
  %(prog)s --scan /dev/disk2        Non-destructive scan
  %(prog)s --scan disk2 --destructive   Destructive verify (erases data!)
  %(prog)s --reformat /dev/disk2    Reformat with recommended FAT filesystem
        """,
    )
    parser.add_argument("--scan", metavar="DISK",
                        help="Scan a disk (e.g. /dev/disk2 or disk2)")
    parser.add_argument("--destructive", action="store_true",
                        help="Use destructive write+verify test (erases all data)")
    parser.add_argument("--reformat", metavar="DISK",
                        help="Reformat a disk with recommended FAT filesystem")

    args = parser.parse_args()

    print(f"\n{C.BOLD}disk-check{C.RESET} — Fake USB Drive Detector\n")

    if args.scan:
        cmd_scan(args.scan, destructive=args.destructive)
    elif args.reformat:
        cmd_reformat(args.reformat)
    else:
        cmd_list()


if __name__ == "__main__":
    main()

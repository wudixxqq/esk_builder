#!/usr/bin/env python3
"""Repack an Android v3/v4 boot image with a freshly built kernel Image.

Keeps the stock header (cmdline / os_version / header_version), the stock
ramdisk, and only swaps the kernel payload. The trailing AVB0 footer is
dropped by default because the AVB hash no longer matches after a kernel
swap; flashing therefore requires an unlocked bootloader with verification
disabled.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import struct
import sys

PAGE = 4096


def align(value: int, page: int = PAGE) -> int:
    return (value + page - 1) // page * page


def read_u32(buf: bytes, off: int) -> int:
    return struct.unpack("<I", buf[off : off + 4])[0]


def parse_header(data: bytes) -> dict[str, int]:
    if data[:8] != b"ANDROID!":
        sys.exit("error: not an Android boot image (magic mismatch)")
    return {
        "kernel_size": read_u32(data, 8),
        "ramdisk_size": read_u32(data, 12),
        "os_version": read_u32(data, 16),
        "header_size": read_u32(data, 20),
        "header_version": read_u32(data, 40),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--stock", required=True, help="stock boot.img used as template")
    ap.add_argument("--image", required=True, help="built kernel Image (raw or gzip)")
    ap.add_argument("--out", required=True, help="output boot.img path")
    ap.add_argument("--keep-avb", action="store_true", help="append the stock AVB0 footer verbatim")
    args = ap.parse_args()

    stock = open(args.stock, "rb").read()
    hdr = parse_header(stock)
    print(
        f"stock: header_version={hdr['header_version']} header_size={hdr['header_size']} "
        f"kernel_size={hdr['kernel_size']} ramdisk_size={hdr['ramdisk_size']} "
        f"os_version=0x{hdr['os_version']:08x}"
    )

    if hdr["header_version"] not in (3, 4):
        print(f"warning: header_version={hdr['header_version']} is legacy; layout handling is v3/v4 only")

    # stock segments
    ramdisk_start = align(PAGE + hdr["kernel_size"])
    ramdisk = stock[ramdisk_start : ramdisk_start + hdr["ramdisk_size"]]
    if len(ramdisk) != hdr["ramdisk_size"]:
        sys.exit("error: truncated ramdisk in stock image")
    print(f"stock: kernel@{PAGE} ramdisk@{ramdisk_start} len={len(ramdisk)} magic={ramdisk[:4].hex()}")

    # trailing AVB footer (optional)
    tail_start = align(ramdisk_start + hdr["ramdisk_size"])
    tail = stock[tail_start:]
    avb = b""
    idx = tail.find(b"AVB0")
    if idx >= 0:
        # AVB footer lives at the very end of the partition; keep from the footer's vbmeta start
        print(f"stock: AVB0 marker at tail+{idx}, tail size={len(tail)}")
        avb = tail
    else:
        print("stock: no AVB0 footer found")

    # new kernel payload, kept gzip like stock
    raw = open(args.image, "rb").read()
    if raw[:2] == b"\x1f\x8b":
        kimg = raw
        print(f"kernel: already gzip ({len(kimg)} bytes)")
    else:
        kimg = gzip.compress(raw, compresslevel=9, mtime=0)
        print(f"kernel: gzip {len(raw)} -> {len(kimg)} bytes (ratio {len(kimg)/len(raw):.3f})")

    # header: same bytes, only kernel_size changes
    header = bytearray(stock[:PAGE])
    struct.pack_into("<I", header, 8, len(kimg))

    out = bytearray()
    out += header
    out += b"\x00" * (PAGE - len(header))
    out += kimg
    out += b"\x00" * (align(len(out)) - len(out))
    out += ramdisk
    out += b"\x00" * (align(len(out)) - len(out))

    if args.keep_avb and avb:
        out += avb
        print(f"avb: appended {len(avb)} bytes (signature is stale)")

    open(args.out, "wb").write(out)
    digest = hashlib.sha256(out).hexdigest()
    print(f"\nwrote {args.out}")
    print(f"size={len(out)} ({len(out)/1024/1024:.2f} MiB) sha256={digest}")

    # self-verify
    check = parse_header(bytes(out))
    assert check["kernel_size"] == len(kimg), "kernel_size mismatch after repack"
    assert check["ramdisk_size"] == hdr["ramdisk_size"], "ramdisk_size changed"
    re_rd = bytes(out)[align(PAGE + len(kimg)) : align(PAGE + len(kimg)) + hdr["ramdisk_size"]]
    assert re_rd == ramdisk, "ramdisk payload mismatch after repack"
    print("verify: header/ramdisk consistent, kernel payload replaced OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

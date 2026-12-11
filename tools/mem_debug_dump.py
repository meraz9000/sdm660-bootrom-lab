#!/usr/bin/env python3
"""Dump target memory through Sahara memory-debug mode.

Handles both a fresh handshake (HELLO -> mode 2 -> MEMORY_DEBUG) and a
target that already announced memory debug (--already).

Safety: read only.
"""
import argparse
import struct
import sys

import usb.core
import usb.backend.libusb1

VID, PID = 0x05C6, 0x9008
CHUNK = 0x1000


def open_dev():
    be = usb.backend.libusb1.get_backend()
    dev = usb.core.find(idVendor=VID, idProduct=PID, backend=be)
    if not dev:
        return None
    dev.set_configuration()
    intf = dev.get_active_configuration()[(0, 0)]
    ep_in = [e for e in intf if usb.util.endpoint_direction(e.bEndpointAddress) == usb.util.ENDPOINT_IN][0]
    ep_out = [e for e in intf if usb.util.endpoint_direction(e.bEndpointAddress) == usb.util.ENDPOINT_OUT][0]
    return dev, ep_in, ep_out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--already", action="store_true", help="target already sent MEMORY_DEBUG")
    ap.add_argument("--addr", type=lambda x: int(x, 0), default=0x300000)
    ap.add_argument("--len", type=lambda x: int(x, 0), default=0x3C000)
    ap.add_argument("--out", default="pbl_dump.bin")
    args = ap.parse_args()

    got = open_dev()
    if not got:
        print("no device")
        return 1
    dev, ep_in, ep_out = got

    def rd(n, t=4000):
        try:
            return bytes(ep_in.read(n, timeout=t))
        except usb.core.USBTimeoutError:
            return None

    if not args.already:
        hello = rd(0x30)
        if not hello:
            print("no HELLO (try --already)")
            return 1
        _, _, ver, vmin, _, _ = struct.unpack_from("<IIIIII", hello, 0)
        print(f"hello v{ver}.{vmin}; requesting MEMORY_DEBUG")
        ep_out.write(struct.pack("<IIIIIIIIIIII", 2, 0x30, ver, vmin, 0, 2, 0, 0, 0, 0, 0, 0))

    pkt = rd(0x18)
    if not pkt:
        print("no MEMORY_DEBUG packet")
        return 1
    cmd, plen = struct.unpack_from("<II", pkt, 0)
    print(f"packet cmd=0x{cmd:x} len={plen} raw={pkt.hex()}")
    if cmd not in (0x09, 0x10):
        print("not memory debug")
        return 1

    # answer the debug announcement like a Sahara host
    if args.already:
        ep_out.write(struct.pack("<IIIIIIIIIIII", 2, 0x30, 2, 1, 0, 2, 0, 0, 0, 0, 0, 0))

    if cmd == 0x10:
        table, tlen = struct.unpack_from("<QQ", pkt, 8)
        print(f"debug table @0x{table:x} len 0x{tlen:x}")
        if 0 < tlen <= 0x10000:
            ep_out.write(struct.pack("<IIQQ", 0x11, 24, table, tlen))
            buf = b""
            while len(buf) < tlen:
                more = rd(min(CHUNK, tlen - len(buf)))
                if not more:
                    break
                buf += more
            open("memdbg_table.bin", "wb").write(buf)
            print(f"table saved ({len(buf)} bytes)")

    print(f"reading 0x{args.addr:x}+0x{args.len:x} -> {args.out}")
    out = open(args.out, "wb")
    off = 0
    while off < args.len:
        n = min(CHUNK, args.len - off)
        ep_out.write(struct.pack("<IIQQ", 0x11, 24, args.addr + off, n))
        chunk = b""
        while len(chunk) < n:
            more = rd(n - len(chunk))
            if not more:
                break
            chunk += more
        if len(chunk) != n:
            print(f"  short at 0x{args.addr + off:x} ({len(chunk)}/{n})")
            break
        out.write(chunk)
        off += n
    out.close()
    print(f"wrote {off} bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Sahara command-mode probe.

Reads the target's Sahara command responses (serial, PK hash, HW ID,
software version, READ_DEBUG_DATA) using the CMD_EXEC / CMD_EXEC_DATA
handshake defined in the SDM660 boot_sahara sources.
"""
import struct
import sys

import usb.core
import usb.backend.libusb1

VID, PID = 0x05C6, 0x9008


def main():
    be = usb.backend.libusb1.get_backend()
    dev = usb.core.find(idVendor=VID, idProduct=PID, backend=be)
    if not dev:
        print("no device")
        return 1
    dev.set_configuration()
    intf = dev.get_active_configuration()[(0, 0)]
    ep_in = [e for e in intf if usb.util.endpoint_direction(e.bEndpointAddress) == usb.util.ENDPOINT_IN][0]
    ep_out = [e for e in intf if usb.util.endpoint_direction(e.bEndpointAddress) == usb.util.ENDPOINT_OUT][0]

    def rd(n=0x30, t=3000):
        try:
            return bytes(ep_in.read(n, timeout=t))
        except usb.core.USBTimeoutError:
            return None

    hello = rd()
    if not hello:
        if "--nohello" in sys.argv:
            print("no HELLO: staying in existing command session")
        else:
            print("no HELLO")
            return 1
        hello = None
    if hello:
        cmd, ln, ver, vmin, maxpkt, mode = struct.unpack_from("<IIIIII", hello, 0)
        print(f"hello v{ver}.{vmin} mode={mode} maxpkt=0x{maxpkt:x}")

        ep_out.write(struct.pack("<IIIIIIIIIIII", 2, 0x30, ver, vmin, 0, 3, 0, 0, 0, 0, 0, 0))
        ready = rd()
        if not ready or struct.unpack_from("<I", ready, 0)[0] != 0x0B:
            print("command mode refused:", ready.hex() if ready else "timeout")
            return 1
        print("command mode ready")

    for cc, name in ((1, "serial"), (2, "hw_id"), (3, "pk_hash"), (7, "sbl_version"), (6, "debug_data")):
        ep_out.write(struct.pack("<III", 0x0D, 12, cc))
        r = rd()
        if not r:
            print(f"{name}: timeout")
            return 0
        c, = struct.unpack_from("<I", r, 0)
        if c != 0x0E:
            print(f"{name}: unexpected 0x{c:x} {r.hex()}")
            return 0
        _, _, ccmd, rlen = struct.unpack_from("<IIII", r, 0)
        print(f"{name}: response length {rlen}")

        ep_out.write(struct.pack("<III", 0x0F, 12, ccmd))
        body = b""
        while len(body) < rlen:
            more = rd(min(rlen - len(body), 0x1000))
            if not more:
                break
            body += more
        print("  data:", body[:rlen].hex())
        if name == "debug_data" and rlen >= 16:
            print("  debug entries:", [hex(v) for v in struct.unpack_from("<%dQ" % (rlen // 8), body, 0)])
    return 0


if __name__ == "__main__":
    sys.exit(main())

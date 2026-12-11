#!/usr/bin/env python3
"""Sahara uploader that resynchronises target state first.

Handles leftover RESET_RESP / END_IMAGE_TX packets (sending DONE as needed),
answers a pending HELLO, or blind-answers HELLO_RESP if the target is already
waiting for it. Then transfers the image and reports END_IMAGE_TX status.
"""
import struct
import sys

import usb.core
import usb.backend.libusb1

HELLO, RESP_HELLO, READ, READ64, END_TX, DONE, DONE_RESP, RESET, RESET_RESP = 1, 2, 3, 0x12, 4, 5, 6, 7, 8
MODE_IMAGE_TX = 1


def main():
    path = sys.argv[1]
    payload = open(path, "rb").read()

    be = usb.backend.libusb1.get_backend()
    dev = usb.core.find(idVendor=0x05C6, idProduct=0x9008, backend=be)
    if not dev:
        print("no device")
        return 1
    dev.set_configuration()
    intf = dev.get_active_configuration()[(0, 0)]
    ep_in = [e for e in intf if usb.util.endpoint_direction(e.bEndpointAddress) == usb.util.ENDPOINT_IN][0]
    ep_out = [e for e in intf if usb.util.endpoint_direction(e.bEndpointAddress) == usb.util.ENDPOINT_OUT][0]

    def rd(n=0x30, t=800):
        try:
            return bytes(ep_in.read(n, timeout=t))
        except usb.core.USBTimeoutError:
            return None

    def hello_resp(ver=2, vmin=1):
        ep_out.write(struct.pack("<IIIIIIIIIIII", 2, 0x30, ver, vmin, 0, MODE_IMAGE_TX, 0, 0, 0, 0, 0, 0))

    ready = False
    # Prefer a pending HELLO (clean entry); otherwise re-sync via DONE/RESET
    first = rd(0x30, 1200)
    if first and struct.unpack_from("<I", first, 0)[0] == HELLO:
        ver, vmin = struct.unpack_from("<II", first, 8)
        print(f"hello v{ver}.{vmin}")
        hello_resp(ver, vmin)
        ready = True
    else:
        ep_out.write(struct.pack("<II", DONE, 8))
        while True:
            p = rd()
            if p is None:
                break
            print(f"drained cmd 0x{struct.unpack_from('<I', p, 0)[0]:x}")
        ep_out.write(struct.pack("<II", RESET, 8))
        p = rd(0x10, 2500)
        if p:
            print(f"reset resp 0x{struct.unpack_from('<I', p, 0)[0]:x}")
        hello_resp()
        ready = True

    total = 0
    reconnects = 0
    while True:
        pkt = rd(0x20, 5000)
        if pkt is None:
            if reconnects >= 3:
                print("timeout waiting for request")
                return 3
            reconnects += 1
            print(f"reconnect {reconnects}")
            try:
                usb.util.dispose_resources(dev)
            except Exception:
                pass
            for _ in range(10):
                import time as _t
                _t.sleep(1)
                dev = usb.core.find(idVendor=0x05C6, idProduct=0x9008, backend=be)
                if dev:
                    break
            if not dev:
                continue
            dev.set_configuration()
            intf = dev.get_active_configuration()[(0, 0)]
            ep_in = [e for e in intf if usb.util.endpoint_direction(e.bEndpointAddress) == usb.util.ENDPOINT_IN][0]
            ep_out = [e for e in intf if usb.util.endpoint_direction(e.bEndpointAddress) == usb.util.ENDPOINT_OUT][0]
            hello_resp()
            continue
        cmd, = struct.unpack_from("<I", pkt, 0)
        if cmd == END_TX:
            image_id, status = struct.unpack_from("<II", pkt, 8)
            print(f"END_IMAGE_TX id={image_id} status=0x{status:x} ({total} bytes)")
            if status == 0:
                ep_out.write(struct.pack("<II", DONE, 8))
                r = rd(0x10, 3000)
                if r and struct.unpack_from("<I", r, 0)[0] == DONE_RESP:
                    print("ACCEPTED")
                    if "--fh" in sys.argv:
                        cfg = ('<?xml version="1.0" encoding="UTF-8" ?><data>'
                               '<configure MemoryName="emmc" Verbose="0" AlwaysValidate="0" '
                               'MaxDigestTableSizeInBytes="2048" MaxPayloadSizeToTargetInBytes="1048576" '
                               'ZlpAwareHost="1" SkipStorageInit="0"/></data>').encode()
                        ep_out.write(cfg)
                        for _ in range(6):
                            resp = rd(0x1000, 2000)
                            if not resp:
                                break
                            print("FH:", resp[:200])
                    return 0
            print("REJECTED")
            return 2
        if cmd in (READ, READ64):
            if cmd == READ:
                _, _, image_id, off, size = struct.unpack_from("<IIIII", pkt, 0)
            else:
                image_id, = struct.unpack_from("<I", pkt, 8)
                off, size = struct.unpack_from("<QQ", pkt, 0x10)
            if size > len(payload):
                print(f"bad size 0x{size:x}")
                return 1
            print(f"READ id={image_id} off=0x{off:x} size=0x{size:x}")
            chunk = payload[off:off + size].ljust(size, b"\xff")
            ep_out.write(chunk)
            total += size
            continue
        print(f"unexpected 0x{cmd:x}")
        return 1


if __name__ == "__main__":
    sys.exit(main())

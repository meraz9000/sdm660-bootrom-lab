#!/usr/bin/env python3
"""Sahara image-upload control test.

Uploads any ELF/MBN image the way PBL's Sahara asks for it and reports the
END_IMAGE_TX status word, then confirms acceptance with SAHARA_DONE.
Useful for comparing our rebuilt Coyote image against a stock signed xbl.elf.
"""
import argparse
import struct
import sys

import coloredlogs
import logging
import usb.core

from modules.sahara import (
    EDLDevice,
    send_hello_resp,
    USB_TIMEOUT_MS,
    SAHARA_HELLO_ID,
    SAHARA_END_IMAGE_TX_ID,
    SAHARA_READ_DATA_ID,
    SAHARA_64_BITS_READ_DATA_ID,
    SAHARA_DONE_ID,
    SAHARA_DONE_RESP_ID,
    SAHARA_MODE_IMAGE_TX_COMPLETE,
)

logger = logging.getLogger(__name__)


def main():
    coloredlogs.install(level="DEBUG", fmt="%(asctime)s %(message)s")
    ap = argparse.ArgumentParser()
    ap.add_argument("image", help="image to upload (stock xbl.img or coyote mbn)")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("--resume", action="store_true",
                    help="device is mid-transfer waiting for the 0x40-byte header")
    ap.add_argument("--nohello", action="store_true",
                    help="hello already consumed: answer it with known SDM660 values")
    args = ap.parse_args()

    EDLDevice.verbose = args.verbose
    edl = EDLDevice()
    if not edl.connect():
        return 1

    payload = open(args.image, "rb").read()

    if args.nohello:
        logger.warning("Hello already consumed, sending HELLO_RESP (v2.1, mode 0, pkt 0x400)")
        send_hello_resp(edl, 0, 1, SAHARA_MODE_IMAGE_TX_COMPLETE, 2)
        total = 0
    elif args.resume:
        logger.warning("Resuming: sending pending 0x40-byte header")
        edl.write(payload[0:0x40])
        total = 0x40
    else:
        try:
            data = bytes(edl.ep_in.read(0x30, timeout=USB_TIMEOUT_MS))
        except usb.core.USBTimeoutError:
            logger.warning("No HELLO pending: assuming it was already consumed")
            data = b""
        if data and struct.unpack_from("<I", data, 0)[0] == SAHARA_HELLO_ID:
            cmd, length, ver, ver_min, max_pkt, mode = struct.unpack_from("<IIIIII", data, 0)
            logger.info(f"Sahara v{ver}.{ver_min}, mode=0x{mode:x}, max_pkt=0x{max_pkt:x}")
            send_hello_resp(edl, mode, ver_min, SAHARA_MODE_IMAGE_TX_COMPLETE, ver)
        else:
            logger.warning("Answering with known SDM660 HELLO_RESP (v2.1, mode 0)")
            send_hello_resp(edl, 0, 1, SAHARA_MODE_IMAGE_TX_COMPLETE, 2)
        total = 0

    logger.info(f"Uploading {args.image} ({len(payload)} bytes)")

    while True:
        pkt = edl.read(size=0x20)
        cmd, = struct.unpack_from("<I", pkt, 0)

        if cmd == SAHARA_END_IMAGE_TX_ID:
            image_id, status = struct.unpack_from("<II", pkt, 0x08)
            logger.warning(
                f"END_IMAGE_TX image_id={image_id} status=0x{status:x} "
                f"({total} bytes sent)"
            )
            if status == 0:
                edl.write(struct.pack("<II", SAHARA_DONE_ID, 0x8))
                rsp = edl.read(size=0x10)
                rcmd, = struct.unpack_from("<I", rsp, 0)
                if rcmd == SAHARA_DONE_RESP_ID:
                    logger.warning("IMAGE ACCEPTED (SAHARA_DONE_RESP)")
                    return 0
                logger.error(f"unexpected reply 0x{rcmd:x} after DONE")
                return 1
            logger.error("IMAGE REJECTED by PBL")
            return 2

        if cmd in (SAHARA_READ_DATA_ID, SAHARA_64_BITS_READ_DATA_ID):
            if cmd == SAHARA_READ_DATA_ID:
                image_id, offset, size = struct.unpack_from("<III", pkt, 8)
            else:
                image_id, = struct.unpack_from("<I", pkt, 8)
                offset, size = struct.unpack_from("<QQ", pkt, 0x10)
            if size > len(payload):
                logger.error(f"sanity: requested 0x{size:x} > image 0x{len(payload):x}")
                return 1
            logger.info(f"READ_DATA id={image_id} offset=0x{offset:x} size=0x{size:x}")
            chunk = payload[offset:offset + size]
            if len(chunk) < size:
                chunk = chunk.ljust(size, b"\xff")
                logger.warning(f"  padded short read by {size - len(chunk)} bytes")
            edl.write(chunk)
            total += len(chunk)
            continue

        logger.error(f"unexpected Sahara command 0x{cmd:x}: {pkt[:16].hex()}")
        return 1


if __name__ == "__main__":
    sys.exit(main())

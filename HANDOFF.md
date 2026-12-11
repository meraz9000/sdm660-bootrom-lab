# SDM660 BootROM Lab — Master Handoff

## Purpose and scope

Observational study of Qualcomm SDM660 BootROM behaviour on the author's own lab device (Cat S62). The behaviour in
question corresponds to **CVE-2021-30327**, which is already patched on this firmware; the work documents what the
patched BootROM actually does — how it accepts images, how it authenticates them, what its command surface exposes,
and where the published sequence stops matching the hardware.

This repository is a **measurement log**, not a tool. It does not claim that any sequence succeeds; every statement
below is something that was observed on the device and is reproducible with the included probes. Nothing is flashed,
no vendor image is modified, and each session ends with a power cycle.

---

## TL;DR state

| Area | Observation |
|---|---|
| EDL entry | Solved via test point; reliable with a power cycle per session |
| Sahara protocol | Characterised (v2.1, max packet `0x400`) |
| Image acceptance rules | Determined and reproduced (16-PHDR limit, cert segment, hash-size rule) |
| Image transfer shape | Established: 14-PHDR sparse ELF, code at `0x1000`, transfer ends at `0x2000` |
| Reset-state-machine stage | Reached: 121 resets, then the finish packets are accepted |
| Post-hand-off behaviour | No reinitialisation observed; payload execution not confirmed |
| Fastboot oversized-download behaviour | Measured; the size limit is enforced on this firmware |

**Single blocking item:** a genuine SDM660 PBL (BootROM) dump, needed to map the published sequence's hardcoded
addresses onto this build.

---

## 1. Device and firmware

| Item | Value |
|---|---|
| Model | Cat S62 (non-Pro), Qualcomm SDM660, 4 GB RAM |
| Firmware | `LTE_S02111.11_N_S62_1.009.04`, build date 2022-06-06 |
| Boot state | Bootloader locked, verity enabled, `getvar:unlocked = no`, `secure = yes` |
| USB IDs | EDL `05c6:9008` (`QUSB__BULK`), fastboot `18d1:d00d` |
| Sahara hello | v2.1, `max_pkt 0x400`, HWID `0008c0e101800000` |
| Fused PK hash | `ef2a00defee19d109fbfc75da36b1b99beb7b6f7a822cd0bc6d048f54a934481` |
| Serial (from PBL) | `0x36fab06f` |
| Full OTA | 1.56 GiB, SHA-256 `11089206…ad8f`; `xbl.img`, `abl.img` extracted from it |

EDL is entered by shorting the EDL test pad to GND at power-on (board pads are labelled `DP`, `DM`, `VCHG`, `GND`,
`L13A`, `VBAT`; the working pad is none of the USB data pads). Hold the short while plugging USB, release after 2–3 s.
The SoC must be genuinely powered off between sessions — a cable replug does not reset the BootROM.

---

## 2. Environment

- macOS host, plus a Lima/QEMU Linux VM (`usb-lab`) with USB passthrough and `usbfs_memory_mb=64` for bulk transfers
  above 16 MiB (macOS libusb caps a single bulk transfer at 16 MiB).
- Python venv with `pyusb`, `capstone`, `edlclient`, `Loaders`.
- Reference sequence implementation in `reference-katana/`, payload material in `reference-echidna/`, SDM660 vendor
  source in `reference-sdm660-src/` (not shipped here; see §9).

---

## 3. BootROM findings (all measured)

### 3.1 Sahara image acceptance rules

| Rule | Value / behaviour |
|---|---|
| Max program headers | 16 — header+PHDR table must fit `max_pkt` (`0x400`); 20 headers (`0x4A0`) fail with `END_IMAGE_TX 0x0c` |
| Hash/cert segment | PHDR with `p_flags = 0x02200000` is mandatory, else `0x23` (hash table not found) |
| Hash table size | must equal `e_phnum * 32` (`0x200` for 16 PHDRs); mismatch gives `0x26` |
| Maximum hash-segment size | around the stock size (`0x1b28` accepted); `0x4000` and `0x10000` rejected with `0x26` |
| ELF class/machine | ELF64, `EM_AARCH64` (183), `e_phentsize` 56, `e_ehsize` 64 |
| Stock layout reference | `reference/xbl.img`: 16 PHDRs, header `0x3c0`, hash segment at file `0x1000`, `va 0x9fdb6000`, `image_id 5`, `version 5`, hash `0x200`, sig `0x100`, cert `0x1800` |

Four independent stock SDM660 images (Cat S62, Redmi Note 7, Mi 8 Lite, Mi Pad 4) share a byte-identical hash header
and nearly identical PHDR maps, so the layout is SoC-generic and serves as the reference.

### 3.2 Image authentication

- A Cat-signed image (`xbl.img`) completes the whole transfer: `END_IMAGE_TX status 0`, then `SAHARA_DONE_RESP`.
- Every foreign or unsigned programmer stops **immediately after the hash segment is transferred** (USB I/O error,
  device resets, no `END_IMAGE_TX`). Verified with Xiaomi `jasmine_*_Sdm660_{ddr,lite}.elf` in four variants: valid
  MBN header, zeroed header, reference code words in the slot, hash segment relocated to `0x9fdb6000`.
- Observation: secure boot is fused and PBL verifies the hash-segment certificate chain; only Cat-signed chains pass.
- Consequence: the reset-state-machine stage is the only observed route by which a non-Cat test-signed image can get
  past this gate.

### 3.3 Command mode (works)

`HELLO_RESP` with `mode = 3` yields `CMD_READY (0x0B)`, then `CMD_EXEC (0x0D)` / `CMD_EXEC_DATA (0x0F)`:

| Command | Result |
|---|---|
| `SERIAL_NUM_READ` (1) | `0x36fab06f` |
| `MSM_HW_ID_READ` (2) | `0008c0e101800000` |
| `OEM_PK_HASH_READ` (3) | 96 bytes, three copies of the fused hash |
| `GET_SOFTWARE_VERSION_SBL` (7) | `0` |
| `READ_DEBUG_DATA` (6) | 520 bytes, all zero (no saved crash table) |

Handshake detail: after `CMD_EXEC` the target replies `CMD_EXEC_RESP` with a length; the host must send
`CMD_EXEC_DATA`, and only then is the raw data sent (no packet wrapper).

### 3.4 Memory-debug mode (refused)

`HELLO_RESP` with `mode = 2` returns `0x1B` (memory debug not supported). It is gated on a per-boot crash table, not
on the `TCSR_BOOT_MISC_DETECT` dload bit: writing `0x10` to `0x01F13000` through the cert-segment copy did not change
the mode reported by the next HELLO.

### 3.5 Reset-state-machine behaviour

- Sending `0x13` (`SAHARA_RESET_STATE_MACHINE`) repeatedly decrements the PBL stack pointer by `0x60` per call.
- This device answers **121** resets; the 122nd gets no response and the OUT endpoint stops accepting writes too.
- Therefore the finish packets must be sent after 121 resets, not later.

---

## 4. Payload work

### 4.1 Transfer shapes tried

| Payload | Structure | Outcome |
|---|---|---|
| `coyote_sdm660_prog.mbn` (rebuilt MBN v5) | 20 PHDRs, real hash segment | `0x0c` at PHDR transfer (`0x460 > 0x400`) |
| `coyote_v1_id5.mbn` | 20 PHDRs, `image_id = 5` | same `0x0c` |
| `coyote_v2_hashaddr.mbn` | + hash segment at `0x9fdb6000` | same `0x0c` |
| `coyote_v3_15phdr.mbn` | 15 PHDRs, signed | hash segment requested, then device reset |
| **`coyote_v4_14phdr_plain.elf`** | **14 PHDRs, sparse 8 KiB, code at `0x1000`, no MBN header in the hash slot** | **accepted; sequence reaches the finish stage** |

Key observation: the original `coyote_napali.elf` is an 8192-byte sparse ELF whose `0x02200000` PHDR carries *code*,
not an MBN hash table, and the reference uploader deliberately stops at file offset `0x2000`. Signing it as a real MBN
was wrong: PBL then parses the hash header and applies the checks above. The plain sparse form is what the published
sequence expects.

Merging the six contiguous `0x01000007` segments reduced the PHDR count from 19/20 to 14 without moving any code,
which is what made the header fit `0x400`.

### 4.2 Current run

`reference-katana/run_sdm660.py -s sdm660 -e ../reference-echidna/resources/coyote_v4_14phdr_plain.elf -f <firehose>`

Observed flow:

```
hello v2.1 → payload segments (0x0/0x40/0x1000/0x2000) → 121× 0x13 → finish packets
→ no further response from the BootROM
```

- After the finish packets the 9008 node stays enumerated but silent; neither HELLO nor `MEMORY_DEBUG` is sent.
- ~48 s later the device re-enumerates as a dead 9008 node (watchdog reset) and needs a power cycle.
- Working interpretation: the finish packets land in the published sequence's Napali addresses, which do not match
  this build; the payload is not confirmed to run far enough to reinitialise the USB/Sahara state.

---

## 5. The address mapping problem

Constants inherited from the published Napali sequence and their role:

| Constant | Role |
|---|---|
| `0x14801f7c` | return target inside PBL's relocated Sahara code (stage1 +0x08) |
| `0x14812000` → `0x149ff000`, len `0x1000` | stub copies a code block and jumps to it |
| `0x1480fbb0` | stack pointer set by the stub |
| `0x14802ff8`, `0x14816707` | value written by the stub |
| `0x324948`, `0x325f40` | PBL ROM calls (USB reset/flag, memcpy) |
| `0x326104`, `0x31b224`, `0x311798`, `0x14811690` | stage1 payload |
| `0x1480b498`, `0x3260fc`, `0x3021fc` | stage2 payload |

SDM660 memory map facts from vendor source:

- `SYSTEM_IMEM_BASE = 0x14680000`, size `0x40000`
- `SCL_VMEM_DDI_DATA_BASE = 0x14800000` (a slice of a larger VMEM window; the `0x149ff000` destination fits a 2 MiB window)
- `SCL_SBL1_DDR_BASE = 0x85e00000`, L2 TCM region used by `0x14000000` segments

The VMEM addresses may therefore be valid, but the PBL function offsets and the relocated-handler offset are
build-specific. **A real PBL dump is required** to resolve them.

Published dumps:

| Source | Status |
|---|---|
| `Zenofex/SoC-BootROMs` | has sdm845/sdm850, no SDM660 |
| `mxpro1996/re-Colletion` → `pbl_sdm660_vivo_x21.bin` | degenerate: 99.8 % zeros, one repeated 32-byte page header |
| public payload collections | no SDM660 material |

PBL is mask ROM, so a dump from any SDM660 device (Mi A2/6X, Mi 8 Lite, Redmi Note 7, ZenFone Max Pro M2, Nokia 7 Plus,
Vivo X21, Realme 2 Pro, Oppo R11s) should be identical or near-identical.

---

## 6. Fastboot findings

Measured with raw fastboot packets:

| Probe | Result |
|---|---|
| `getvar:max-download-size` | `805306368` (0x30000000, 768 MiB) |
| `download:` 4 GiB | `FAIL Requested download size is more than max allowed` |
| `download:` 512 MiB | `DATA…` → `OKAY` |
| `download:` 768 MiB (full) | completes in ~18 s, `OKAY`, bootloader healthy afterwards |
| `oem device-info` | verity true, device unlocked false, critical unlocked false |

Static check at `0x35f3c` (command table entry at `0x73980`): the handler parses the declared size, compares it with
the configured maximum at `ctx+0x68`, and only then answers `DATA<size>`.

The well-known ">16 MiB hang" turned out to be a protocol slip on the host side (one extra byte started a new
command, so the bootloader waited for the rest of it) — not memory corruption. The oversized-download behaviour of
older SDM660 firmware is **not reproducible on this build**; the limit is enforced.

---

## 7. Next steps (in order)

1. **Obtain a genuine SDM660 PBL dump.** Easiest: any second SDM660 device that can reach EDL; dump the ROM window
   (`0x300000`–`0x3C000` is the sdm845 window; confirm the base for SDM660). A raw dump is sufficient.
2. **Derive the SDM660 equivalents** of the constants in §5: relocated-handler offset, the two PBL ROM calls, stub
   copy source/destination, stack address.
3. **Patch the payload and stage blobs.** Stage1/stage2 are byte blobs in `soc_data.py`; the stub is the code segment
   at `0x1000` of the payload (literal pool at `0x85e28038`…`0x85e28068`).
4. **Confirm USB/Sahara reinitialisation.** The observable criterion is a device that re-enumerates and sends a HELLO
   after the finish packets; today it does not.
5. **Load a test-signed Firehose programmer** once the authentication gate is passed, then read partitions with
   standard Firehose XML.

Secondary ideas if no PBL dump becomes available:

- Sweep the reset count around 121 together with variations of the `0x14801f7c` trampoline offset.
- Re-check whether the memory-debug gate can be satisfied by fabricating the crash table it expects.

---

## 8. Gotchas

- **HELLO is consumed by any probe.** After a manual probe, start the next uploader with the hello already answered
  (`upload_sync.py` handles both cases).
- **`SAHARA_RESET (0x07)` wedges the macOS USB node** (`Errno 13`, then `Errno 60`). Prefer a power cycle between
  experiments; a cable replug does not reset the BootROM state.
- **The reference uploader stops at offset `0x2000` and reports success itself**; it never sees PBL's verdict. Use
  `tools/upload_sync.py` when the actual `END_IMAGE_TX` status matters.
- **macOS libusb caps bulk transfers at 16 MiB**; use the Linux VM for larger transfers.
- **More than 16 PHDRs breaks the transfer** at the PHDR request, with status `0x0c`.

### Reference implementation changes in this project

- `modules/upload.py`: 1 MiB chunking; END_IMAGE_TX path sends empty write + 6× 512-byte nulls + empty write.
- `katana.py`: tolerant hello read (answers with HELLO_RESP if the hello was already consumed); reset loop breaks on a
  missing response; post-hand-off reconnect polls for a re-enumerated device and recognises `MEMORY_DEBUG` packets.
- `run_sdm660.py`: SDM660 profile (sdm845 constants aliased, `reset_cnt` tuned to 121).
- `soc_data.py`: `USB_TIMEOUT_MS` overridable via `KATANA_TIMEOUT_MS`.

---

## 9. Repository layout

```
HANDOFF.md                  this file
README.md                   short entry point
tools/upload_sync.py        Sahara uploader with state re-sync, reports the real END_IMAGE_TX status
tools/control_upload.py     minimal uploader + status probe
tools/cmd_mode.py           Sahara command-mode queries
tools/mem_debug_dump.py     memory-debug handshake and range dumper (needs debug mode)
payloads/coyote_v4_14phdr_plain.elf   current transfer shape (14 PHDRs, sparse)
payloads/coyote_v3_15phdr.mbn         signed 15-PHDR variant
payloads/coyote_v1_id5.mbn            signed 20-PHDR, image_id patched
payloads/coyote_v2_hashaddr.mbn       signed 20-PHDR, hash segment at 0x9fdb6000
payloads/coyote_napali.elf            original published payload (reference)
payloads/crash_rom.elf                ROM-destination probe
reference/xbl.img                     stock signed SDM660 XBL (authoritative layout)
reference/LinuxLoader.efi             ABL module (fastboot command loop, download handler)
```

---

## 10. Reproduction quick reference

```bash
# EDL command-mode queries (device in 9008, hello pending)
python tools/cmd_mode.py

# Upload the current payload and see the real PBL verdict
python tools/upload_sync.py payloads/coyote_v4_14phdr_plain.elf

# Full sequence run (from reference-katana/)
python run_sdm660.py -s sdm660 -e ../payloads/coyote_v4_14phdr_plain.elf -f <firehose>

# Inspect the stock layout
python - <<'PY'
import struct
d = open('reference/xbl.img','rb').read()
phoff, = struct.unpack_from('<Q', d, 0x20)
entsz, phnum = struct.unpack_from('<HH', d, 0x36)
print('phnum', phnum, 'hdr', hex(0x40 + phnum*entsz))
print('hash header', [hex(w) for w in struct.unpack_from('<10I', d, 0x1000)])
PY
```

---

## 11. Intent and status

This is an observational study of **already-patched** BootROM behaviour, carried out on the author's own device for
educational purposes. Nothing is flashed, no vendor image is altered, and every experiment is reversible by a power
cycle. No sequence presented here is claimed to succeed; the value of the document is the measured behaviour of the
SDM660 BootROM — its image rules, its authentication gate, its command surface, and the exact point where the
published CVE-2021-30327 sequence stops matching this build.

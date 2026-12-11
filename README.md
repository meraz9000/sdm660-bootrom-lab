# SDM660 BootROM Lab

Observational study of Qualcomm SDM660 BootROM behaviour on a **personal lab device** — a Cat S62 running firmware
`LTE_S02111.11_N_S62_1.009.04`. The behaviour studied corresponds to **CVE-2021-30327**, which is already patched on
this firmware; the point is to document what the patched BootROM actually does, step by step.

This is a **measurement log**, not a tool. No sequence presented here is claimed to succeed. Nothing is flashed and
no vendor image is modified: all work is non-persistent RAM activity over EDL (Sahara) and fastboot, and every
session ends with a power cycle.

## Read this first

**[HANDOFF.md](HANDOFF.md)** — the master document: measured BootROM behaviour, image-acceptance rules, the
authentication gate, transfer shapes tried, the remaining address-mapping problem, tooling, and next steps.

## Observed state

- EDL via test point: solved.
- Sahara protocol and image rules: characterised.
- Transfer shape: established (14 PHDRs, sparse ELF, code at `0x1000`).
- Reset-state-machine stage: reached (121 calls, finish packets accepted).
- Post-hand-off behaviour: no reinitialisation observed; execution not confirmed.
- Fastboot oversized-download behaviour: measured; the limit is enforced on this build.

## Layout

```
HANDOFF.md     master handoff for the next agent
tools/         Sahara uploaders and protocol probes (pyusb)
payloads/      payload material used in the measurements
reference/     stock xbl.img and LinuxLoader.efi (ABL) for layout comparison
```

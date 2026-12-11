# SDM660 BootROM Lab

Educational research on a **personal lab device** — a Cat S62 (Qualcomm SDM660, firmware
`LTE_S02111.11_N_S62_1.009.04`). The aim is to understand how an already-patched Qualcomm BootROM bug behaves in
practice, by reversing the boot chain and reproducing the EL3 execution primitive of **CVE-2021-30327** step by step.

Nothing is flashed and no vendor image is modified: all experiments are non-persistent RAM work over EDL (Sahara)
and fastboot, and every experiment is reversible with a power cycle.

## Read this first

**[HANDOFF.md](HANDOFF.md)** — the master document: measured BootROM behaviour, image-acceptance rules, the
authentication gate, the payload formats tried, the remaining address-port problem, tooling, and next steps.

## Quick state

- EDL via test point: solved.
- Sahara protocol and image rules: fully characterised.
- Payload upload shape: solved (14 PHDRs, sparse ELF, code at `0x1000`).
- Exploit trigger: reached (121 reset-state-machine calls, finish packets accepted).
- Payload execution: faults on Napali BootROM addresses; a genuine SDM660 PBL dump is needed to port them.
- Fastboot CVE-2021-1931: measured, patched on this firmware.

## Layout

```
HANDOFF.md     master handoff for the next agent
tools/         Sahara uploaders and protocol probes (pyusb)
payloads/      Coyote variants used in the experiments
reference/     stock xbl.img and LinuxLoader.efi (ABL) for layout comparison
```

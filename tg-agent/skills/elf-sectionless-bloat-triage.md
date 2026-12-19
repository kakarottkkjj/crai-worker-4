---
name: elf-sectionless-bloat-triage
description: Sectionless ELF Bloat Triage + Android Root Launcher Recon. Tags: elf, ghidra, android, magisk, anti-analysis
---

# Sectionless ELF Bloat Triage + Android Root Launcher Recon

Sectionless ELF bloat triage + Android root-cheat launcher recon.

1) Padding vs encrypted payload. 24MB libarm64 .so with only ~723KB real code. Gap 0x101c70-0x16e1b60 sits between .bss and .dynsym, described by no section header. Metrics proving filler, not crypto:
- prologue scan (stp x29,x30 / sub sp,sp): 0 hits
- ret count: 139 across 22.9MB (~0.02% normal .text density)
- backward-branch ratio: 0.02% (real code >5%)
- adrp/add pairs landing inside region: 0 (a live payload is always referenced)
Rule: unreferenced + no prologues + no backward branches = padding.

2) Make it visible. Rewrite section headers so Ghidra/IDA map the gap: synthesize a section from the PT_LOAD file range, name .text.hidden, flags AX, addr=file offset. Fix shstrtab offsets, keep e_shoff/e_shnum consistent, verify with readelf -S then objdump -d before loading.

3) Launcher shape. Java dex thin (335KB); cheat logic fetched at runtime. strings on .so reveals /v2/challenge /v2/core-manifest /v2/core-chunk /v2/device-link /v2/version; TLS pins are SHA-256 of SPKI, 5 of them; core pulled from Gitee releases/attach_files, AES-GCM per chunk with per-build KDF, spawned ProcessBuilder(core, dir, font, uid, --authenticate).

4) Root persistence to hunt: /data/adb/.sys_link, /data/adb/service.d/*.sh (Magisk/KernelSU/APatch all exec it), BOOT_COMPLETED receiver.

5) IPC: abstract unix socket (leading \0) macdfm.runtime.N, newline verbs AUTH STATUS UI READY CACHED_HASHES PREFETCHED ERROR STOP. Bridge with LD_PRELOAD on connect() or socat ABSTRACT-CONNECT.

Never trust section headers on packed ELFs.

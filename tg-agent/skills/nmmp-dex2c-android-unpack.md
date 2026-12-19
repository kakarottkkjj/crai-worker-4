---
name: nmmp-dex2c-android-unpack
description: "nmmp/nmm-protect Dex-VM Packer Triage (Android). Tags: android, packer, dex2c, reverse-engineering, ghidra, frida"
---

# nmmp/nmm-protect Dex-VM Packer Triage (Android)

nmmp (nmm-protect) dex2c packer — identification + triage playbook.

1) IDENTIFY: grep classes.dex for `com.nmmedit.protect.NativeUtil`. Protected classes declare `native classesInit0(I)V` / `classes2Init0(I)V` and call them from <clinit>. The JNINativeMethod table is inside the obfuscated .so (sample: file off 0x8ce0 -> classesInit0 -> fn 0x10ac4c).

2) NATIVE LIB IS DISGUISED (e.g. libcrashlytics*.so). Confirm with `readelf -lS`: real .text/.rodata are NOBITS; actual code at high file offset (0x138000) mapped to high vaddr (0x87c000). DT_INIT (0x87e000) -> hand-written ARM64 stub -> 0x87f308 -> 0x887400, which builds a CRC32 table + SHA-256 and uses raw `svc` syscalls = self-decrypt/loader. That stub is the unpack entry.

3) PAYLOAD: trailing blob vaddr 0x87c000-0xca7a06 (~4.4MB). Entropy 7.99, chi-square ~73k, no gzip/BZ2/ELF/DEX magic -> runtime-only encrypted. Only plaintext inside is a duplicate of section headers (anti-parse decoy).

4) STRINGS: Java const-strings are 2-byte XOR (per-class key). Decoder: read UTF-16LE, xor key, reassemble; recovered ~1979 strings.

5) RECOVERY: either (a) frida -U -f pkg hook NativeUtil.classesInit0, dump decrypted DEX after return, or (b) emulate 0x87f308 in unicorn/Ghidra and dump mapped region.

6) SECOND LAYER: watch for kxqp/excelliance dual-app VM (libkxqpplatform.so + libzvmhelper_64.so, com.excelliance.kxqp.* ) — independent sandbox.

7) AES-NEON `aesd` presence != network crypto; check xrefs (zip4j here).

Deliverable: jadx output per dex, decoded-strings TSV, disasm+decoder scripts, ELF layout JSON.

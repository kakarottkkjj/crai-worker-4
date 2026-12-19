---
name: android-loader-splitmix64-decoy-triage
description: Android Cheat-Loader APK: splitmix64 String Decrypt + Decoy Blob Triage. Tags: android, reverse-engineering, string-decryption, splitmix64, unicorn, root-loader, triage
---

# Android Cheat-Loader APK: splitmix64 String Decrypt + Decoy Blob Triage

Loader-APK triage playbook (UI shell + server-delivered native core).

1) Shape check: `unzip -l x.apk` -> ~15 entries, one classes.dex + one huge lib*.so = launcher, not the app. `jadx -d out x.apk` + `apktool d -f x.apk`. Grep manifest/dex for a package rename (declared `com.*.monitor` vs code path `com.*.launcher`), `su`/`Runtime.exec`, and hardcoded host arrays used as "line" failover.

2) splitmix64 inline string cipher: find per-function sequence state += 0x9E3779B97F4A7C15; z=(z^(z>>30))*0xBF58476D1CE4E5B9; z=(z^(z>>27))*0x94D049BB133111EB; z^=z>>31; then XOR over adjacent byte literal. Decrypt by emulation, not reimplementation: unicorn `Uc(UC_ARCH_ARM64, UC_MODE_ARM)`, map code page + stack, x0=out buf, x1=index, hook code and stop on `ret`, read buf. Batch every JNI trampoline -> full string table (132 recovered). Keep the script; re-run per version.

3) Decoy blob triage (saves hours): for the multi-MB blob inside .so, `readelf -S` (falls outside all SHF_ALLOC sections), `readelf -r` (zero relocations into range), then disassemble and compute every adrp+imm target: none land in [start,end). No section + no relocs + no xrefs = dead weight; do not emulate it.

4) Root contract: in the root helper class locate cache dir (/data/misc/*-core-cache, 0700 root) holding core, core.gz, device.dex, lib*.so, origin apk; signature verify is RSA/EC + PSS/PKCS1 over the bundle, then ProcessBuilder(core, dir, font, uid, "--authenticate") with env vars naming line file and launcher package. Core injects into the game process.

5) Network: HTTPS JSON endpoints /v2/{version,core-manifest,core-bootstrap,core-chunk,device-link,challenge}, challenge/replay + pinned TLS, multi-host failover. Document protocol; the real cheat payload is server-signed and not in the APK, so offline extraction is impossible by design.

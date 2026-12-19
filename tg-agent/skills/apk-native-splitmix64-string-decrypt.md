---
name: apk-native-splitmix64-string-decrypt
description: APK Native RE: splitmix64 Keystream String Decryption + Unrecoverable Blob Triage. Tags: android, reverse-engineering, native-re, splitmix64, string-decryption, ghidra, tls-pinning, apk
---

# APK Native RE: splitmix64 Keystream String Decryption + Unrecoverable Blob Triage

APK→native RE playbook: splitmix64 string crypto + unrecoverable payload triage

1. `apktool d a.apk` and `jadx -d out a.apk`. Thin Java means the logic lives in `lib/<abi>/*.so`.
2. `file` + `readelf -S` the .so: stripped, NDK-built. Flag any sectionless RWX segment and its entropy (`binwalk -E` or a byte histogram).
3. JNI: `grep -a 'Java_' lib.so`. RTTI in `.data.rel.ro` leaks C++ namespaces (e.g. `fate::auth::SecureProtocol`) — use them to map the class graph.
4. Encrypted string table: rodata blob xref'd from exactly one decryptor. Algorithm is a splitmix64 keystream XOR, byte-wise:

```c
s += 0x9E3779B97F4A7C15ull;
z  = s;
z  = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
z  = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
z ^= z >> 31;
plain[i] = enc[i] ^ (z & 0xff);
```

Entries are length-prefixed. Reimplement as a Ghidra script or plain python over the dumped rodata to recover all strings: API endpoints (`/v2/challenge`, `/v2/core-bootstrap`, `/v2/core-manifest`, `/v2/core-chunk`, `/v2/device-link`), error codes, hardcoded C2 IPs.
5. TLS pinning: N SHA-256 leaf hashes plus a root subject baked in → hook `SSL_get_verify_result` / swap the TrustManager.
6. Big blob: sectionless RX, entropy ~7.36, zero static xrefs from `.text` → encrypted/VM payload, not statically recoverable. Dump at the mmap/decrypt site or get the key from the server.
7. Root gating: path enumeration (Magisk, KernelSU, APatch, SuperSU), staging under `/data/local/tmp`, process masking via a fake `sys_healthd` cmdline.

Ship zip: jadx Java, apktool smali, manifest+res, Ghidra pseudocode per function, full disasm, string dump, ELF metadata, `decrypt_strings.py`.

---
name: libtgpa-rust-jni-cheat-loader
description: libtgpa.so: Rust JNI Cheat Loader — Auth-v2 Crypto, Dobby Hooks, memfd Module Delivery. Tags: reverse-engineering, rust, android, jni, dobby, x25519, hkdf, chacha20, anti-frida, ghidra
---

# libtgpa.so: Rust JNI Cheat Loader — Auth-v2 Crypto, Dobby Hooks, memfd Module Delivery

libtgpa.so (2,571,304 B, ARM64, NDK r29, stripped) — Rust game-cheat loader.

Triage: file/readelf -s; strings -t x for panic paths -> tgpa\src\*.rs (28 files), curve25519-dalek 4.1.3, ring 0.17.14, rustls 0.23.46, aes 0.8.4, tungstenite 0.24.0, httparse 1.10.1, data-encoding 2.11.1.
Exports: JNI_OnLoad@0x1af988, __tgpa_dobby_linkprobe -> Dobby inline-hook engine.
JNI: RegisterNatives (slot 215 / off 0x6b8) on com/ngocbaocheat/loader/NbcLoader: nativeInitEnv(Stringx5)V@0x1e9784, nativeSetLicense(String)V@0x1e98d4.
Endpoint: edge.aovcheat.com/ws @0x9e886.
Crypto: X25519 basepoint @0x8c940, ChaCha20 sigma @0x8be10; HKDF salt 'nbc-auth-v2-session'@0x9f0a5, info 'nbc-auth-v2-session-key'@0x9f0b8; frame 'nbc-auth-v2-hello'; fields license_key_enc / license_key_nonce / client_pubkey / server_pub_hint / apk_cert_sha256 / signature; canary / challenge_id / canary_response; rekey 'nbc-rekey-v1'.
Delivery: 'nbc-lib-v1' chunked, verified total_hash/chunk_hash/lib_sig, entry e_hack_v2_entry; fallback S1 memfd+dlext -> S5 /data/local/tmp/.m_XXXXXX; memfd_seal.
Anti-analysis: /proc/self/maps@0x129670, 0x12ace8, 0x1d893c; /proc/self/cmdline, /proc/self/fd, dl_iterate_phdr, getauxval, mincore; anti_frida.rs / anti_debug.rs / integrity.rs / stealth.rs; sigaction crash handler.
Method: parse .eh_frame -> 4380 functions; Python ELF literal scanner for Rust &str (ptr,len) pairs -> 1117 literals; Ghidra DecompMany.java batch decompile.

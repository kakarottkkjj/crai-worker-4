---
name: rust-arm64-stripped-recovery
description: Reversing Stripped Rust ARM64 .so (Ghidra + eh_frame + panic literals). Tags: reverse-engineering, rust, arm64, ghidra, jni, elf, decompilation
---

# Reversing Stripped Rust ARM64 .so (Ghidra + eh_frame + panic literals)

Reversing stripped Rust ARM64 .so (libtgpa.so-style). No jadx/apktool — native ELF.

1) Fn recovery: parse .eh_frame FDE entries (Ghidra/Capstone) to enumerate functions. Got 4380 funcs.
2) Decompile: Ghidra headless (5218/5222 ok, 4 fail).
   ghidraRun headless -import lib.so -scriptPath tools -postScript DecompileAll.java
3) Reconstruct source tree: dump R_AARCH64_RELATIVE relocations -> resolve to .rodata panic-location literals. Rust embeds "src/path/file.rs:LINE". 841 literals -> 188 modules / 30 first-party + crate deps (ring, rustls, tungstenite, curve25519-dalek). Group funcs by owning module.
4) JNI: JNI_OnLoad -> FindClass + RegisterNatives. Parse native method slot table (class name + sig + fn ptr per slot) to recover native signatures (e.g. nativeInitEnv(String×5)V, nativeSetLicense(String)V).
5) Infra/keys: grep .rodata strings for ws:// endpoints, auth-v2 HMAC challenge labels, X25519/ChaCha20 sigma+IV constants. Chunked memfd loader: module tag -> e_entry via memfd_create+dlopen, fallback /data/local/tmp/.m_XXXXXX.
6) Anti-analysis signals: /proc/self/maps, /proc/self/cmdline, /proc/self/fd/, anti_frida, integrity, Dobby-YYYYMMDD hooking string.

Output: ALL_FUNCTIONS.c + src/ module tree + index_elf.tsv + literals. Note: Rust asm not 1:1 recoverable; empty modules = inlined/absent.

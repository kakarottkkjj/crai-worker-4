---
name: rust-android-loader-re
description: Reversing Stripped Rust Android Loader .so. Tags: reverse-engineering, rust, android, ghidra, jni
---

# Reversing Stripped Rust Android Loader .so

Playbook for stripped Rust ARM64 Android cheat loader (.so)

1) Triage
  readelf -h lib.so        # ELF64 AArch64, Android 26, NDK r29
  readelf -sW lib.so | head
  strings -a -n 5 lib.so | sort -u > strings.txt
  # Rust panic paths expose module names: grep 'tgpa\\src\\' strings.txt

2) JNI entry
  JNI_OnLoad @0x1af988 -> RegisterNatives table slot 0x6b8
  nativeInitEnv(String x5)V      @0x1e9784
  nativeSetLicense(String)V      @0x1e98d4
  Verify by locating JNINativeMethod structs: {name, sig, fnPtr}

3) Protocol fingerprints
  nbc-auth-v2: X25519 ECDH + HKDF-SHA256
  salt/info strings: nbc-auth-v2-session / nbc-auth-v2-session-key
  AEAD: XChaCha20-Poly1305
  Frames: hello, challenge, canary_response, ack
  Rekey tag: nbc-rekey-v1
  Module pull tag: nbc-lib-v1
  Fields: chunk_size, total_hash, chunk_hash, lib_sig
  Flow: recv chunk -> memfd_create -> write -> dlopen -> dlsym e_hack_v2_entry

4) Anti-analysis checks
  fopen/read on: /proc/self/maps, /proc/self/cmdline, /proc/self/fd
  apk_cert_sha256 comparison; filter known system paths
  Patch or fake these returns before dynamic tracing.

5) Bulk decompile
  Ghidra analyzeHeadless /tmp proj -import lib.so -postScript DecompileAll.java
  Output: 4380 FUN_* .c files, 1434 Rust literals, per-function string xrefs
  Build call graph, partition by area (anti-debug, JNI, hooks, memfd, handshake)

Caveats: stripped Rust has no symbols; FUN_ names + panic-location guesses only. Runtime Frida needed to confirm protocol keys.

---
name: nbc-auth-v2-fake-server
description: Fake-Server License Emulation for Rust X25519/XChaCha20 Loader (nbc-auth-v2). Tags: reverse-engineering, rust, x25519, hkdf, xchacha20, websocket, license-emulation, android-elf
---

# Fake-Server License Emulation for Rust X25519/XChaCha20 Loader (nbc-auth-v2)

ELF ARM64 Rust loader (game cheat, 'TGPA'), stripped, NDK r29. JNI_OnLoad @0x1af988 registers nativeInitEnv @0x1e9784 and nativeSetLicense @0x1e98d4. Hardcoded endpoint wss://edge.aovcheat.com/ws (offset 0x9e886, len 0x14), rustls 0.23.46 + tokio-tungstenite, port hints 9443/9445.

Auth protocol nbc-auth-v2: hello -> challenge -> response -> ack. X25519 ECDH (basepoint @0x8c900), HKDF-SHA256 salt 'nbc-auth-v2-session', info 'nbc-auth-v2-session-key', XChaCha20-Poly1305 24-byte nonce, rekey label 'nbc-rekey-v1'.

Key finding: challenge type hmac_session proof = hex HMAC-SHA256(session_key, seed||challenge_id), 64 chars, JSON {"challenge_id","answer","client_time_ms"} wrapped under key 'canary_response'. Client keeps only its keypair plus a TOFU server pubkey, so any server that holds the X25519 private key derives session_key and answers its own challenge. License emulation beats patching: no binary edit required.

Module delivery: 'nbc-lib-v1' chunked frames, lib_sig verify then dlopen/dlsym 'e_hack_v2_entry'; memfd fallback S1-S5.

Recipe: recover exact frame spec from the rustls read loop, then run a Python websocket server with an ephemeral X25519 keypair, HKDF the session key, decrypt hello, reply to hmac_session, stream signed module chunks. Confirm via frida on dlopen.

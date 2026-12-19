---
name: android-unsigned-core-manifest-substitution
description: Android Server-Gated Core: Substitute Payload When Manifest Is Unsigned. Tags: android, frida, tls-pinning, native-obfuscation, apk-patching, licensing
---

# Android Server-Gated Core: Substitute Payload When Manifest Is Unsigned

Pattern: server-gated Android licensing where the payload, not the key, is the weak link.

Triage
- apktool d app.apk; jadx -d out app.apk; unzip -o app.apk 'lib/*'
- readelf -lW lib/arm64-v8a/*.so | awk '/LOAD/' — a huge R+X segment (e.g. 23MB @ 0xf5c70) with dense NOP/bl runs = VM-flattened code. Don't decompile it; treat as a black box and find the trust boundary instead.
- strings -n 8 lib.so | grep -Ei 'https?://|/v[0-9]/|X-[A-Z]|sha256|pin|spki' → endpoints, custom header prefixes, pin material.

Decision rule
- If POSTs need a native-built envelope (server returns PROTOCOL_REJECTED without it), auth is server-side. Stop forging requests.
- Read the delivery chain instead: bootstrap → downloadToken → manifest → chunk.
- If manifest integrity is SHA-256 only (no signature/RSA/Ed25519 verify in client), the client trusts any core you serve: self-host manifest+chunks, repoint base URL. A hash proves nothing without a signature.

Client bypass
- frida -U -f com.pkg -l hook.js
- Hook the gate class (AuthProtocol.* or short obfuscated a.b.c names): return true, skip envelope construction.
- 2 SPKI pins are usually a table in .so: hook SSL_get_verify_result / X509_check_host, or patch the table to a pin you control.
- For a shipped APK, translate the same hooks into smali patches.

Asset fallback
- Manifest asset names often match public filenames on code mirrors; grep manifest, fetch from the mirror before reversing the VM.

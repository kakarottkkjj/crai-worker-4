---
name: xposed-string-xor-sha256-decoder
description: Xposed Module Custom String Obfuscation (Base64 + SHA256 XOR Keystream). Tags: android, xposed, string-obfuscation, reverse-engineering, jadx, smali
---

# Xposed Module Custom String Obfuscation (Base64 + SHA256 XOR Keystream)

Pattern seen in R8-obfuscated Xposed/Android modules: decoy string blobs are Base64 followed by a per-32-byte XOR keystream. Per class, key differs.

Decoder: b = b64decode(blob); for block i: ks = SHA256(key || BE32(i>>5)); out[i] ^= ks[i%32]. Then UTF-8 decode. Note the shift is i>>5 (32-byte granularity), int32 big-endian.

TeleVip exact keys: C0318l6 -> 're-televip|n0t1ce|clone:v1'; C0166fl -> 're-televip|c0de1517|premium:v1'. Yields feature keys, hook targets, infra strings.

Workflow: jadx full decompile (710 java); apktool smali (777 class); grep base64-looking static literals in p000/*; locate decoder referencing java.security.MessageDigest SHA-256 + a static String key field; extract key; run decode over all blobs. decode_all.py reproducible.

Locate hook sites in smali: scan findAndHookMethod/XposedHelpers string-literal args; 'lookback' parse walks backward to recover declaring class. Sites using dynamic getDeclaringClass() cannot be statically resolved — flag for runtime dump of compat.json.

Infra/license signs: ECDSA P-256 pubkey embedded, hardcoded cert-hash pin, /ping telemetry (id/v/a/cv/f/l). Good indicators of premium/license gate to bypass.

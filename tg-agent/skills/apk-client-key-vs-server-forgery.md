---
name: apk-client-key-vs-server-forgery
description: APK Client Key ≠ Server Forge: Classify Before Assuming. Tags: apk-reversing, protocol-reversing, x25519, tls-pinning, native-blob, frida
---

# APK Client Key ≠ Server Forge: Classify Before Assuming

Client-side key in APK ≠ ability to forge server. Verify before assuming.

1) Classify key. Extract hex pair from AuthProtocol.create(). Test battery:
- X25519(clamp(h1),base)==h2 ? keypair
- sha256(h1)==h2 / reverse ? derivation
- HMAC-SHA256(k=h1,m∈{h1,h2,h1‖h2,h2‖h1,ε})==h2 ? mac
- entropy: distinct bytes; 0 zero bytes => real secret
All FAIL + high entropy => NOT-A-KEYPAIR: two independent 32B secrets (PSK + KDF input).

2) Why sync key fails. PSK only authenticates client->server. Server signs responses with secret NOT in APK. Challenge-response (challenge()->srv->request()->srv->decode() verify): faking response needs server signing secret/DB.

3) TLS pin extract. Pull embedded certs from smali array + pin-set field. SPKI:
openssl x509 -in c.der -inform der -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64
If pins == ISRG Root X1/X2 => weak root pin (any LE cert passes), still blocks self-signed CA.

4) Encrypted .so. High entropy ~22MB at fixed offset, 0 xref from .text, 32B JNI trampolines (=no logic), has curve25519 basepoint + ChaCha20 'expand 32-byte k', no AES S-box => encrypted blob. Static read impossible; runtime-dump after decryptor via Frida at blob offset.

Possible: read key; forge server resp NO; local fake srv NEEDS pin bypass+patch decode(); on-device license bypass via hook decode(); plaintext protocol via blob dump.

One-liner: readable key = client key already trusted. Server holds what you can't read.

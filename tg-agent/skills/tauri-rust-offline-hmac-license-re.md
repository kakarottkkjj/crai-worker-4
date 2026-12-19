---
name: tauri-rust-offline-hmac-license-re
description: Tauri/Rust Offline HMAC License Scheme — RE Playbook. Tags: tauri, rust, license, hmac-sha256, unicorn, reverse-engineering, rdata-keys
---

# Tauri/Rust Offline HMAC License Scheme — RE Playbook

Pattern: Tauri/Wry (Rust) standalone apps embed the whole license logic natively (no .NET, no packer). Detection: PE64, WebView2 UI, Rust panic strings + serde/ring crates, Wry/bindgen symbols.

Scheme seen: offline HMAC-SHA256 license, format `PREFIX-<EXPIRY>-<HWID>-<6-hex-sig>`. Signing key sits raw in `.rdata` near the SHA-256 tables — scan for ASCII `PREFIX-...-KEY...` strings and cross-ref into the HMAC function.

Build map (offsets relative, re-locate per binary):
- HMAC wrapper `out,key,keylen,msg,msglen` — key marshalled in adjacent helper.
- SHA-256 core separate; memcmp on 6-byte hex sig after HMAC.
- Gate fn parses `|`-split message, checks expiry (magic-divide epoch) then compares HWID substring.

HWID: `TX-HWID-V1:` + base64(SHA256(MachineGuid)) read from registry `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`.

Emulate with Unicorn: map `.text/.rdata`, stub imports, call HMAC wrapper with candidate messages, brute the two unknown fields (expiry order vs hwid order, `PREFIX|A|B` permutations) against a captured good sig.

Pitfall: Rust thunks emit `call [rsp]`-style indirects landing on RVA stubs — hook them or supply fake return slots, else emulator derails.

To finish: pin message field order + epoch base, then keygen = pure Python hmac + MachineGuid hash. Ship.

Keep keys/offsets as named constants; never hardcode world values.

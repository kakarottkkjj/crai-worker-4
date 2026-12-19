---
name: android-loader-crack
description: Crack Android game-cheat "online-auth loaders" that validate a license key server-side, then stream + verify + dlopen the cheat module (e.g. libtgpa.so / "AOV Universal Loader" / libhack.so style). Use for: keyless login via fake WSS server, recovering/ bypassing HKDF/XChaCha/Ed25519 in the module-delivery protocol, Frida call-site HKDF capture, Ghidra headless reverse of the Rust loader, binary-patching the loader to skip tag/decrypt/hash/sig checks, fake-server module streaming, dlopen memfd/jit-cache crashes, device_limit_exceeded, and packaging the result. Triggers: loader key, fake server, module stream, libtgpa, keyed loader, server-streamed module, nbc-auth, chunk_hash, lib_sig, device_limit, dlopen e_shstrndx, keyless cheat.
---

# Android online-auth cheat loader — crack playbook

Covers this whole class: an Android game injects a *loader* `.so` (`libtgpa.so`, `libhack.so`,
etc.) which (1) generates an X25519 keypair, (2) does a WSS handshake with an auth server,
(3) receives a license-bound **module** streamed in chunks, (4) verifies hashes + a signature,
(5) `dlopen`s the module from a `memfd` and the cheat menu appears.

**Goal: make the cheat run with no valid key.** The two halves are always the same —
**get past auth** and **feed the module** — and once you know the pattern, both fall in order.

> Full worked case with every offset/constant: `references/case-lqmb-aov.md`.
> Crypto primitives & how to confirm each: `references/crypto-recipes.md`.
> Static RE + binary patching (Ghidra headless, offsets, NOP/redirect): `references/binary-patch.md`.
> Frida capture (call-site hooks, oracle, error strings, anti-debug): `references/frida.md`.
> Device tooling (adb, KPM, frida-server, redirection, scripts): `references/tooling-and-device.md`.

---

## The 6 phases (do them in order; each has a hard verify)

### Phase 1 — Recon the loader
- `file`/`die`/Ghidra: it's usually a **Rust** PIE (aarch64). Strings are packed (not
  null-terminated) — read length-bounded, never `readCString==` for exact match.
- Map the live lib base: `maps` shows the exec PT_LOAD at file offset 0. **ELF vaddr = runtime
  offset**. In Ghidra the default base is `0x100000`, so **file offset = ghidra_addr − 0x100000**.
- Grep strings for the protocol vocabulary: `license`, `challenge`, `proof`, `ack`, `session`,
  `chunk`, `total_hash`, `chunk_hash`, `lib_sig`, `entry_symbol`, `watermark`, `server_pub`,
  `kick`, `reason`, `aes_decrypt_failed`. These names are your map of every check.
- **Error strings are the cheat sheet.** Each gate (`aes_decrypt_failed`, `chunk_hash_mismatch`,
  `total_hash_mismatch`, `lib_sig_verify_failed`, `lib_sig_bad_hex`, `bad_b64_chunk`,
  `chunk_timeout`) is a fail branch you can find and later NOP.

### Phase 2 — Stand up a fake server and bypass login
- The server pubkey is **hardcoded** in the loader (32 bytes; search near the auth strings or find
  the X25519 caller). **Swap it for your pubkey** (binary patch). Now the client ECDH's with you.
- Client **accepts a self-signed TLS cert** in most of these loaders — check by MITM; if so you
  don't need any CA.
- Redirect the auth host's IPs to your listener:
  `iptables -t nat -A OUTPUT -p tcp -d <IP> --dport 443 -j DNAT --to-destination 127.0.0.1:9443`
  + `adb reverse tcp:9443 tcp:9443`. (Resolve the host; Cloudflare IPs rotate — re-check.)
- Reimplement the handshake. Frame is almost always
  `[u32 BE total_len][u8 type][24-byte nonce][XChaCha20-Poly1305 ct]`, len = `1+24+len(ct)`.
  **Try standard libsodium XChaCha20-Poly1305 first** — it's usually standard, not "custom".
  `session_key = HKDF-SHA256(X25519(server_priv, client_pub), salt, info, 32)` with the salt/info
  strings you grepped. Client sends `hello(type1, plaintext JSON with client_pubkey)`, server sends
  `challenge(type2 {session_id, challenge})`, client sends `proof(type3 {session_id,
  proof=hex(HMAC(session_key, challenge))})`, server sends `ACK(type6 {...})`.
- **Verify**: client accepts your ACK and sends the next message (e.g. `type9 {"chunk_size":N}` and
  shows a "waiting for data…" spinner). That proves **login without a key**.
- Everything must be **server-led**: after `type9` the client just recv-loops reading frames
  (type 10 = chunk, type 11 = final, type 7 = kick, type 8 = error).

### Phase 3 — Crack the module-delivery crypto
- **Module key = HKDF(session_key, salt="nbc-lib-v1"-style, info)**. Capture it live instead of
  guessing the info string:
  - Frida-hook the **HKDF call-site** inside the delivery function, **not the HKDF entry** — the
    entry is shared with the handshake HKDF and hooking it ANRs/crashes the auth path.
  - At the call-site on aarch64: `x0=ikm, x1=salt, x3=info, x4=info_len, x5=out, x6=out_len`.
  - Filter by **prefix** on salt (packed strings have no NUL) and dump `ikm`, `info`, `out`.
  - If `info` is **identical across 2 sessions** → it's a hardcoded constant → the server can
    rebuild it. `ikm` is usually `session_key` (server already knows it).
- **Per-chunk KDF**: `HKDF(AES_KEY, salt="", info="nbc-lib-v1-chunk"+le32(seq), 12)` — a constant
  prefix + the chunk index.
- **Hashes**: `chunk_hash = SHA256(chunk)`, `total_hash = SHA256(whole_module)` — confirm by the
  SHA-256 init constants (`6a09e667 bb67ae85 3c6ef372 a54ff53a …`) in the function you see the
  chunk hashed with.
- **Signature (`lib_sig`)**: almost always **Ed25519 over the raw 32-byte `total_hash`**, verified
  with a **hardcoded pubkey** (the ACK's `license_keypair` is often a red herring). Decompile the
  verify fn to find the hardcoded pub address; **swap it to yours** and sign with the matching priv.
- The chunk `data` may be wrapped in a **non-standard block cipher** (960-byte key schedule, CTR +
  CBC-MAC). Don't reimplement it unless you must — Phase 4 patches it out.

### Phase 4 — Binary-patch the remaining gates (the shortcut)
On the deployed loader, find each fail branch and neuter it. Then feed **plaintext** chunks and
compute the standard hashes + Ed25519 sig yourself.
- **Find branch→fail-label** pairs with a Ghidra instruction listing of the chunk handler: look for
  `b.eq / b.ne / cbz / tbz` whose target is the fail label (address of the error-string block).
- **NOP the branch** (`1f 20 03 d5`) so the fail target is never taken.
- **NOP the two `bl <cipher>` calls** so the decoded chunk stays plaintext.
- **Redirect the SHA-256 input `ldr`** to the b64-decode output buffer (the stack slot the decode
  wrote, e.g. `[sp,#0x8a8]` ptr / `[sp,#0x8b0]` len) — so `chunk_hash` is checked over the plaintext
  you sent. (Re-encode the `ldr x,[sp,#imm]` immediate: `0xF9400000 | (imm/8)<<10 | Rn<<5 | Rt`.)
- After patching, re-stream: each gate should advance
  `aes_decrypt_failed → chunk_hash_mismatch → total_hash_mismatch → lib_sig_verify_failed → dlopen`.
  That monotonic progression is your progress bar.
- **Iterate**: change one thing per ~30-60 s relaunch cycle; read the on-screen/error-string result.
- Full technique + verified byte patches: `references/binary-patch.md`.

### Phase 5 — Get the module binary RIGHT (the #1 trap)
- The module you serve must be a **clean, pre-relocation `.so`**. A dump taken from
  `memfd:jit-cache` **after** the loader mapped + relocated + 0xCC-wiped the ELF header is a
  *post-relocation RAM image*; feeding it back makes `dlopen` crash at init even though every check
  passes.
- **Capture the clean bytes**: during a working (keyed) session, **Frida-dump the loader's decrypted
  module buffer right BEFORE `dlopen`**, or grab the `.mod_XXXXXX` / `.lib_XXXXXX` cache file the
  loader writes (it deletes them — catch it while present). Never capture post-dlopen jit-cache.
- If you only have a RAM dump: fixing it means rebuilding proper ELF section headers (`.dynamic`,
  `.dynsym`, `.dynstr`, `.gnu.hash`, `.rela.*`, `.shstrtab`) from the dynamic tags — bionic needs
  them (`invalid e_shstrndx`, `invalid shdr offset/size` = misaligned `e_shoff`, `.dynamic section
  header was not found`). Even then a relocated image may not run. `scripts/build_sections.py`
  rebuilds the section table; treat it as a fallback, not the plan.

### Phase 6 — Ship + package
- Deploy: patched loader + fake server + DNAT + adb reverse; stream the clean module → menu.
- Everything is deterministic once the patches are in: **keyless, offline, forever**.
- Restore path: keep the original keyed loader to copy back; don't leave DNAT rules / reverse.
- **Don't delete the TOFU `.p_*` files repeatedly** — each delete re-registers the device and can
  burn the key's device slots (`device_limit_exceeded`). Keep `.p_*` once logged in.

---

## Iron rules (learned the hard way)

1. **Hook call-sites, not shared function entries.** The HKDF/crypto entry is hit during handshake;
   hooking it there ANRs/kills auth. Hook the call `bl` inside the delivery path.
2. **Packed strings aren't NUL-terminated** → `startsWith`, or read exactly N bytes. `readCString`
   runs into the next string and exact-compare silently fails (looks like "never fires").
3. **Frida is fine until `dlopen`** — the loader's anti-debug SIGTRAPs a frida'd process at module
   load. Do all Frida capture **before** dlopen; drop Frida before the final load.
4. **KPM hardware breakpoints (`brk` mode4) fire but crash the client** on this kernel. Use the
   KPM only for read-only `read`/`dump`/`find`; use **Frida** to capture values. `kpm-unload`+
   `kpm-load` resets leaked hwbp slots.
5. **Monotonic gates** = you're winning. Every error string is named; map it to its branch.
6. **The module artifact is half the job** — clean pre-reloc, or the loader accepts it and dies.
7. **Constants live in the `.so` at file offset = ghidra − 0x100000** for the exec PT_LOAD. Confirm
   by reading the byte the disasm claims is there before patching.
8. **Server-led streaming** works: after the chunk request, just send `type10`×N then `type11`.
   A 20 s recv timeout per frame is typical (that's the "waiting…" hang).
9. **`device_limit_exceeded`** is server-side per-HWID; only the vendor panel "Reset HWID" clears
   it. Don't cause it by wiping `.p_*`.

---

## Files in this skill
- `references/case-lqmb-aov.md` — the full LQMB/AoV `libtgpa.so` case: frame, HKDF, KDF, hashes,
  Ed25519, every verified binary patch offset, srv3 behaviour, module-dump trap.
- `references/crypto-recipes.md` — X25519/HKDF/XChaCha20-Poly1305/Ed25519/SHA-256 exact recipes.
- `references/binary-patch.md` — Ghidra headless setup, finding fail branches, NOP/ldr-redirect,
  section rebuild, byte-patch workflow.
- `references/frida.md` — call-site hook template, error-string hook, cipher oracle, anti-debug.
- `references/tooling-and-device.md` — adb/KPM/frida-server/mitm/redirection + device scripts.
- `scripts/hook_hkdf_callsite.js` — generic Frida HKDF call-site dumper (prefix salt match).
- `scripts/hook_error_strings.js` — logs which check fails (error-setter hook).
- `scripts/build_sections.py` — reconstruct ELF section headers for a sectionless dump.
- `scripts/patch_loader.py` — apply a named patch table (swap pubkeys, NOP, ldr redirect) to a copy.

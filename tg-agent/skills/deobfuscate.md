---
name: deobfuscate
description: Deobfuscation, string decoding (XOR/Base64/AES/RC4) and archive/script forensics for obfuscated samples.
---

# Skill: Deobfuscation, String Decoding & Archive Forensics

## Trigger
Applies to `.zip`, `.tar`, `.gz`, `.js`, `.py`, `.ps1`, `.sh`, obfuscated scripts, XOR/Base64/AES/RC4 decoding, or malware/script analysis.

## Standard Execution Playbook
1. **Never execute untrusted obfuscated scripts blindly** — inspect statically first (`file`, `head`, `strings`, AST/regex).
2. **Write a clean Python decoder script** (`decode.py`) to statically reverse layers (Base64, Hex, XOR, Zlib/Gzip, Marshaled/Eval layers, JS string arrays).
3. **Verify decoded output** and save clean readable output (`decoded_output.txt` or `deobfuscated.<ext>`).
4. **MANDATORY:** Package decoded artifact(s) + `decode.py` and deliver via `send_file`!

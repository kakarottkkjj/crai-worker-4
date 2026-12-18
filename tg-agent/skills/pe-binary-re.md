---
name: pe-binary-re
description: PE/ELF/native binary reverse engineering: disassembly, byte patching, anti-tamper/CRC bypass, UPX unpack, keygen.
---

# Skill: Binary / PE / ELF / Native `.so` Reverse Engineering

## Trigger
Applies to `.exe`, `.dll`, `.elf`, `.so`, `.bin`, `.o`, or prompts mentioning PE, ELF, assembly, disassembly, patch bytes, anti-tamper, CRC, keygen, unpack, UPX.

## Fast Tool Setup
- Built-in: `file`, `strings`, `readelf`, `objdump`, `nm`, `xxd`, `python3`.
- Install Python RE libs on demand: `pip install -q pefile capstone pyelftools lief`.
- UPX unpack: `sudo apt-get update -qq && sudo apt-get install -y -qq upx-ucl && upx -d target.exe`.

## Standard Execution Playbook
1. **Identify binary:** `file`, architecture, sections, imports/exports, packer signatures (`UPX`, `VMProtect`, `Themida`, `PyInstaller`, `Electron asar`).
2. **Locate target logic:** Cross-reference key strings (`Invalid key`, `License`, `Expired`, `Success`) to VA/file offset; disassemble surrounding branch guards (`CMP/TEST/JZ/JNZ/CBZ/CBNZ`).
3. **Patch & Verify:**
   - Always keep backup of original binary.
   - Apply minimal byte patch via Python script, verify patched disassembly with `capstone` or `objdump`, log exact `offset: old_hex -> new_hex`.
   - **MANDATORY:** Call `send_file` with the patched binary + short patch log!

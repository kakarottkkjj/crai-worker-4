---
name: apk-re
description: Android APK reverse engineering: jadx/apktool decompile, smali/native .so patching, repack, zipalign, apksigner verify, KernelSU emulator testing.
---

# Skill: Android APK Reverse Engineering, Decompile & Patch

## Trigger
Applies to `.apk`, `.xapk`, `.apks`, `.dex`, `.so`, or prompts mentioning APK, Android, smali, jadx, apktool, Xposed, Hook, JNI, auth/license bypass.

## Fast Tool Setup (Ubuntu Sandbox)
- **Full Java/Kotlin Decompile (`jadx`):**
  ```bash
  if [ ! -x /tmp/jadx/bin/jadx ]; then
    curl -sSL https://github.com/skylot/jadx/releases/download/v1.5.1/jadx-1.5.1.zip -o /tmp/jadx.zip && unzip -q /tmp/jadx.zip -d /tmp/jadx && chmod +x /tmp/jadx/bin/jadx
  fi
  /tmp/jadx/bin/jadx -d out_src --no-debug-info input.apk
  ```
- **Smali Unpack / Repack (`apktool`):**
  ```bash
  curl -sSL https://github.com/iBotPeaches/Apktool/releases/download/v2.10.0/apktool_2.10.0.jar -o /tmp/apktool.jar
  java -jar /tmp/apktool.jar d input.apk -o out_smali -f
  ```
- **Quick Manifest & DEX Inspection (Python):** `pip install -q androguard` (when jadx isn't needed).
- **Native `.so` Inspection:** `readelf -Ws`, `readelf -d`, `objdump -d`, `strings -n 6`.

## Standard Execution Playbook
1. **Recon in 1 command:** Check size, SHA-256, `unzip -l` (count `.dex`, list `lib/*/*.so`, check packers like `libjiagu`, `libDexHelper`, `libEPIC`, `libdex2c`, `libvirbox`, `libpairip`).
2. **If user asks to decompile / extract source:**
   - Run `jadx -d out_src input.apk` (add `--deobf` if obfuscated).
   - Verify `out_src/sources/` is non-empty.
   - Package cleanly: `zip -rq decompiled_source.zip out_src`
   - **MANDATORY:** Call `send_file({ path: "decompiled_source.zip", caption: "Source code đã dịch ngược (jadx)" })`!
3. **If user asks to audit auth / license / hooks:**
   - Search `out_src` or `out_smali` with `grep -rnE "license|verify|auth|key|token|http|isVip|isPro|premium|check"`.
   - Identify exact class, method, and line numbers; inspect native JNI exports (`Java_*`, `JNI_OnLoad`) if logic is in `.so`.
4. **If user asks to patch & rebuild APK:**
   - Backup original APK first.
   - Patch smali or native `.so` cleanly, rebuild with `apktool b`, sign with `apksigner` / `uber-apk-signer` (download jar if needed), verify signature, and send `patched_signed.apk` via `send_file`.

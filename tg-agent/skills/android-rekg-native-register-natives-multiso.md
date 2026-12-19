---
name: android-rekg-native-register-natives-multiso
description: Android Native RE: Multi-.so RegisterNatives + Signature Gate. Tags: android, reverse-engineering, jadx, apktool, register-natives, jni, uinput, r8, repackage, packer
---

# Android Native RE: Multi-.so RegisterNatives + Signature Gate

Target: repackaged native Android app (Kotlin/Compose + JNI), R8 full-mode single dex, arm64-only .so.

Workflow:
1. jadx 1.5.1 for .java; apktool 2.10.0 for smali cross-check (jadx fails on switch-on-string / giant funcs → read smali).
2. `unzip -o app.apk -d out` + `readelf -d`/`nm -D`/`strings` each `.so`.
3. Verify signing: `apksigner verify -v app.apk` → if `CN=Android Debug` and scheme v3-only = repackage, not Play Store artifact.

Multi-.so RegisterNatives trick:
- Multiple `.so` (e.g. guard + input) each do `JNI_OnLoad` → `RegisterNatives` on the SAME class (`com/alphamouse/pro/engine/N0`). Method table index `[env+0x6b8]` (slot 215).
- Count methods: disassemble near `RegisterNatives` call, look for `mov w3,#N` (w3 = nMethods). `mov w3,#3` = exactly 3 methods in that lib.
- Guard lib with signature check: methods `a()Ljava/lang/String;`, `o([B)Z`, `p(Landroid/content/Context;)Z` — `p()` wraps `hasSigningCertificate` to gate at runtime; `a()` returns license string.
- Input lib holds `/dev/uinput` + injects strokes; opens `Alpha Mouse Virtual Touch` device.
- Decoy native-name table built on stack → static string search yields only the signature-set, not per-method mapping. To map: `frida -U -f pkg -l hook.js` hooking `RegisterNatives` to dump `JNINativeMethod[]` (name, sig, fn) live.

Assets/strings to grep:
- `assets/alpha_license_public.pem` RSA-4096 = license verifier.
- `alpha_supabase_publishable.txt` → `sb_publishable_...` = Supabase project URL recoverable by matching prefix in smali.
- `assets/main.jar` → `com.topjohnwu.superuser.internal.*` = libsu RootServerMain (Shizuku/root path).
- `libpairipcore.so` present but only stub (`VMRunner` + removed blob) = PairIP already stripped.

Offline-bypass recipe (struct):
- Patch smali branch checking signature gate (`hasSigningCertificate`) → force `p()` return true.
- Patch `N0.a()` return / `U4.i` license fields to local values so JWT RS256 check short-circuits.
- Mock the license endpoint (e.g. local HTTPS with same host) to satisfy `license_exp/lease_v/account_only/engine_nonce/play_version_code` chain.

Pitfalls:
- apktool + compileSdk 36 chokes on `layout_height=0xfffffffe` — ignore, doesn't block smali.
- R8 renamed classes (`s/U4`, `n1/w`), generics partial → not original source, treat as decompile.
- Static strings only give sigs; runtime `frida` on `RegisterNatives` is the only reliable full native map for decoy-table libs.

Reproduce script: `decompile.sh` = jadx + apktool + unzip asset

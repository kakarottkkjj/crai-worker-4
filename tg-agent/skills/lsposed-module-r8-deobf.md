---
name: lsposed-module-r8-deobf
description: Reversing LSPosed Modules Against R8-Obfuscated Target. Tags: lsposed, r8, jadx, dexkit, xposed, apk-reversing
---

# Reversing LSPosed Modules Against R8-Obfuscated Target

# Reversing an LSPosed module hooking an R8-obfuscated app

**Signal:** APK is NOT the target app. Package name, manifest and lack of packer reveal an LSPosed/LibXposed module. Verify by `AndroidManifest.xml` `<meta-data android:name="xposedmodule"...>` and absence of `application` class doing anything useful.

## 1. Confirm clean decompile
```
jadx -d out --no-res target.apk      # java ~3.5k files typical
apktool d -f target.apk -o smali      # keep smali_app
```
If jadx stalls on a class, it's usually `assets/*.dex` loaded dynamically — decompile each extra dex separately (`jadx classes.dex`). Count leftover `smali_app` methods; ~28/219 classes staying as smali is normal.

## 2. Locate obfuscated target classes
Module ships a schema to map friendly names -> obfuscated names:
```
unzip -p target.apk assets/symbol-schema.json | jq '.profiles[] | {ver, rev, symbols|length}'
```
Each profile is keyed by target app version. Look for a DexKit (ex-DexKit/org.luckypray) dependency in `classes*.dex` to resolve names at runtime:
```
smali_classes*/**/DexKit*  ->  confirms runtime className lookup
```
When writing your own module, mirror this: ship `symbol-schema.json` and resolve lazily via DexKit rather than hardcode R8 names.

## 3. Discover network surface
```
strings classes*.dex res/raw/* | grep -E 'https?://|/v[0-9]+/' 
grep -R "certificate\|PubKey\|verify" smali_classes*/ | head
```
Catalog responses signed with **ECDSA P-256** — PEM pubkey lives in `res/raw/`. Reports endpoint likely has a blacklist obfuscating tokens (androidId, cookie, message body) before upload.

## 4. Native libs
```
readelf -d lib/arm64-v8a/*.so | grep -E 'NEEDED|SONAME'
strings -n6 lib/arm64-v8a/lib*.so | grep -E 'dl_iterate|__system_property|frida'
```
Pattern seen: guard lib only calls `dl_iterate_phdr` to check whether the target's real `.so` (e.g. `libzrtc.so`) is loaded — no anti-debug, no signature check. Drop it when bypassing.

## 5. Tweak keys
`SharedPreferences` named `tweaks` holds ~40 booleans mapping 1:1 to feature hooks. `grep -h 'getBoolean("' smali_classes*/ -or | sort -u` gives you the whole attack surface in one shot.

## Rebuild
`apktool b` -> `zipalign -p 4` -> `apksigner sign --ks` — LSPosed reads it fine as a systemless module.

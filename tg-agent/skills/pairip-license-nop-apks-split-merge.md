---
name: pairip-license-nop-apks-split-merge
description: NOP PairIP license check in DEX + merge Play .apks bundle. Tags: android, pairip, apks, apkeditor, dex-patching, apksigner
---

# NOP PairIP license check in DEX + merge Play .apks bundle

Play-style .apks bundle (base + split_config.vi + split_config.arm64_v8a + split_config.xxxhdpi) → universal APK.

1) Merge, keep every split:
  java -jar APKEditor.jar m -i app.apks -o universal.apk
Verify 4 modules present: locales '--_--' 'vi', lib/arm64-v8a/*.so, all mipmap densities. Confirm classes.dex and .so byte-identical to split copies (sha256 compare) — no recompression of payload.

2) PairIP license check lives in DEX, not native (when no VMRunner/native VM present):
Pattern: com.pairip.application.Application.attachBaseContext -> LicenseClient.checkLicense -> super.attachBaseContext
Find call site: search b71x10fa1c0100 = invoke-static {v1}, Lcom/pairip/license/LicenseClient;->checkLicense()V
Patch to 000000000000 (nop x6). Recompute DEX header: adler32 @0x08, SHA-1 @0x0C..0x20 over body. Post-patch bytes: 000000000000 6f207e1c10000e00 (nop x3, invoke-super, return-void). Validate with androguard parse.

3) Signature: strip META-INF, zipalign -P 16 (16KiB .so page alignment, mod16384==0), apksigner sign --v3-signing-enabled true (keep v1 JAR), apksigner verify.

Caveat: covers DEX-layer license only. Native signature self-check in .so not addressed — needs runtime test or hook. Reinstall with adb install -r -d if signature changed.

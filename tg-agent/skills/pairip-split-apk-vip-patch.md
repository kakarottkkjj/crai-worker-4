---
name: pairip-split-apk-vip-patch
description: Merging Split APKs + PairIP License Patch + 16K Align Recipe. Tags: android, pairip, apktool, split-apk, patching, smali
---

# Merging Split APKs + PairIP License Patch + 16K Align Recipe

Merging split APKs (base + split_config.*) into one sideloadable APK:
1. apktool d base.apk -o base ; apktool d split_*.apk -o splitN
2. Merge splitN assets, lib/arm64-v8a/*.so, res/xxxhdpi into base tree; merge manifest; remove <split> tag.
3. Manifest fix: strip android:requiredSplitTypes and android:splitTypes from <manifest>/<application> — else INSTALL_FAILED_INVALID_APK on install.
4. apktool b base -o out.apk
5. .so and resources.arsc MUST be STORED (uncompressed): zip -0 -X out.apk lib/arm64-v8a/*.so resources.arsc
6. 16K pages: zipalign -P 16 -f 4 in.apk out.apk (else -p -f 4)
7. apksigner sign --ks key.jks --v1 --v2 --v3 out.apk

PairIP (com.pairip.application.Application) bypass:
- LicenseClient.checkLicense() invoked in PairIP Application.onCreate. Smali: nop the invoke and/or return-void in LicenseClient.checkLicense.
- Unpatched app bounces to LicenseActivity "Something went wrong" — confirms gate.

Local VIP/premium flag (smali):
- UserEntity.isVip() -> const/4 v0,0x1 ; return v0
- UserDataStore.isPremium() -> true
- loadChayeAd() -> return-void (kill ads)

Verify on emulator: crai-emu test app.apk emu_test.png ; crai-emu snap step.png at each step (launch, past login, after fix). Confirm logcat clean, all dex load, Settings shows "Cancel Subscription", premium script opens without paywall.

Limit: local flag only; server-side entitlement stays free, API-gated features stay closed.

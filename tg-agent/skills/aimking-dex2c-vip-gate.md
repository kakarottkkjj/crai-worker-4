---
name: aimking-dex2c-vip-gate
description: "Dex2c Obfuscation + Server-Side VIP Gate Fingerprint (AimKing 3.6.8). Tags: android, reverse-engineering, dex2c, native-analysis, frida, apk, packer"
---

# Dex2c Obfuscation + Server-Side VIP Gate Fingerprint (AimKing 3.6.8)

App: AimKing 3.6.8 (com.xxxx.seconding), 8 Ball Pool cheat. Engine pkg com.aimline.pro.client. Protection: NMEDIT/dex2c + ZVM libkxqpplatform.so (~5MB) + KXQP arm kxqp_pollution. All Activity/engine Java methods are dex2c native stubs via NativeUtil.classes2Init0 → real code hosted in repurposed libcrashlytics.so (crashlytics lib reused as JNI engine, common dex2c NDK trick). Manifest/strings/resources still readable.

VIP state: APData flags mIsA1/mIsB/mIsQ/mIsT/mIsALPT, mOId=order id, mMMap=device map; prefs "BCDEFGHI" key "<uid>-ilf". Authority server-side: Firebase https://ballline-cfg-up1.firebaseio.com, method resell/i1LI1LI (also dex2c), bound to FCODE/DeviceID, 4 devices/month limit. No offline license, no trial; dialog: install payment env, VIP auto-detected, $64/MONTH.

Emu: original APK installs+opens to Main in NO-VIP (Welcome→dialog→Main). To bypass: Frida or native-patch the dex2c methods in libkxqpplatform.so/libcrashlytics.so, re-sign APK, retest. Offline APK patch alone insufficient — VIP gate expects Firebase callback on FCODE/DeviceID; hooking must forge the native VIP/​resell return path, not just prefs.

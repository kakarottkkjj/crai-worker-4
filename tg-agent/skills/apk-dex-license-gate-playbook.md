---
name: apk-dex-license-gate-playbook
description: APK License-Gate Triage, In-Place Dex Patching & Server-Backed License Design. Tags: apk, dex, license-bypass, frida, ed25519, reverse-engineering
---

# APK License-Gate Triage, In-Place Dex Patching & Server-Backed License Design

APK license-gate RE/rebuild playbook (root device-spoofer case: no obf, no pinning, no anti-tamper).

Triage: unzip -o app.apk 'classes*.dex'; grep -a for getPackageInfo|GET_SIGNATURES|SigningInfo, Cipher|MessageDigest|KeyStore, java/net|OkHttp|Retrofit, licen|trial|expire|token|hwid. Zero hits => no client gate exists; all value sits behind `su -c` on device.

Dex string patch: tools/patch_dex_strings.py rewrites equal-length strings, then repairs header: adler32 at 0x08 over bytes[12:] (LE), SHA-1 20B at 0x0C over bytes[32:], file_size at 0x20. Keeps jadx/baksmali output valid.

Boolean gate in smali: invoke-static Lx;->check()Z -> const/4 v0, 0x1 (or force return-void). Frida route: hook the fn -> true, plus SharedPreferencesImpl.getBoolean -> true (hook_gate_template.js).

Rebuild proof: keytool -genkeypair -keyalg RSA -keysize 2048 -dname CN=Other; apksigner sign --ks new.jks --out out.apk in.apk; zipalign -c -v 4 out.apk; apksigner verify --print-certs out.apk. Foreign CN still PASS V3 => no anti-tamper. cmp -l orig.apk out.apk should show only ~32B drift (2 strings + header).

Real gate (server holds what client can't mint): never return true — return payload (12 profile fields + apply script + KPM params) so a UI patch yields nothing. token = Ed25519_SIGN(uid, exp, nonce, sha256(sig)); nonce 5-10 min TTL with server replay cache; sig hash inside token kills re-signing; HKDF(token)->AES payload key; verify in libverify.so stripped, direct syscalls, no JNI symbols. Root device = dumpable, so sell subscription not perpetual.

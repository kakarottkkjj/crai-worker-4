---
name: android-kernelsu-emulator-testing
description: Run, test, and debug root-required Android APKs, su callers, Magisk/KernelSU/Zygisk/LSPosed modules, and Frida runtime hooks on the headless Android 14 x86_64 KernelSU-Next emulator (crai-emu start-ksu, crai-emu ksu-install, crai-emu test, crai-emu snap, crai-emu tap) with realtime Telegram screenshots.
---

# Android KernelSU-Next Emulator Testing Playbook (`crai-emu`)

## 1. Choose the Right Emulator Mode
- **Standard non-root APK / PairIP / License / UI patch testing (fastest):**
  - `crai-emu test <patched.apk_or_split_dir> emu_test.png`
  - Uses Android 11 (`API 30`, `x86_64`, `userdebug` with `adb root` + `frida-server`).
- **Root-required APKs (`su -c`), KernelSU/Magisk `.zip` modules, Zygisk/LSPosed testing:**
  - `crai-emu start-ksu` (defaults to `kernelsu-next`; also supports `kernelsu`, `finasu`)
  - Boots Android 14 (`API 34`, `x86_64` Google Play) with LKM-patched `ramdisk.img` (`avd-ksu.py --allow-shell`), KVM hardware acceleration, real `su -c` (`uid=0`), and `frida-server`.

## 2. Installing & Testing Modules on KernelSU-Next
```bash
# 1. Boot KernelSU-Next Android 14 emulator
crai-emu start-ksu

# 2. Verify real KernelSU root
adb shell "su -c id"
adb shell "su -c '/data/adb/ksud --version'"

# 3. Install any Magisk / KernelSU / ZygiskNext / LSPosed module .zip headless
crai-emu ksu-install /path/to/module.zip

# 4. Inspect installed modules & scripts
adb shell "su -c 'ls -la /data/adb/modules'"

# 5. For Xposed/LSPosed modules that hook a target host app:
crai-emu setup-lsposed
adb install -r -g module.apk
adb install -r -g target_host_app.apk
crai-emu lsposed-enable <module_pkg> <target_pkg>
# Launch target_host_app and verify LSPosed hook logs + realtime screenshots:
adb logcat -c
adb shell monkey -p <target_pkg> -c android.intent.category.LAUNCHER 1
sleep 4
crai-emu snap lsposed_hooked.png
adb logcat -d -t 200 | grep -iE "LSPosed|Xposed|Hook" | tail -n 30
crai-emu lsposed-log

# 6. Kernel-level eBPF HTTPS/TLS capture (PREFERRED for anti-Frida / SSL-pinning apps — zero CA cert, zero /proc/maps footprint):
crai-emu ebpf-tls start
# Launch app & interact, then read plaintext TLS traffic captured from kernel eBPF:
crai-emu ebpf-tls dump 80
crai-emu ebpf-tls stop

# 7. Fallback MITM proxy capture (for structured JSONL HTTP/HTTPS logging):
crai-emu mitm start
crai-emu mitm dump 40
crai-emu mitm stop
```

## 3. Testing Root-Required APKs + Realtime Screenshots
1. Install APK (`adb install -r -g app.apk` or `adb install-multiple -r -g base.apk split_*.apk`).
2. Clear logcat (`adb logcat -c`) and launch app (`adb shell monkey -p <pkg> -c android.intent.category.LAUNCHER 1`).
3. **Capture & send realtime screenshots at each milestone:**
   - Step 1 (Launch): `crai-emu snap step1_launch.png` → `send_file` immediately with caption.
   - Step 2 (Interact — tap buttons/dialogs): `crai-emu tap <x> <y>` → `crai-emu snap step2_after_tap.png` → `send_file`.
   - Step 3 (Verify no crash): check `adb shell pidof <pkg>` and scan `adb logcat -d` for `FATAL EXCEPTION`, `AndroidRuntime`, `SIGSEGV`, `SIGABRT`, `UnsatisfiedLinkError`, `avc: denied`.
   - If crashed: read exact stack trace, fix patch/module, rebuild, re-test, and send post-fix screenshot (`step3_fixed.png`) before uploading the final standalone `.apk`/`.zip` deliverable.

## 4. Architecture & Scope Limits (Be Honest)
- Emulator kernel is **`x86_64` (`kernel-ranchu`)** with KVM:
  - Pure Java/Kotlin/DEX apps, `x86_64` native apps, and most ARM apps via `libndk_translation` run cleanly.
  - **KernelPatch `.kpm` modules** (APatch) are ARM64 kernel ELFs and CANNOT be loaded into an `x86_64` KernelSU kernel — analyze/patch/repack `.kpm` statically and note that live `.kpm` loading must be done on a real ARM64 APatch device.

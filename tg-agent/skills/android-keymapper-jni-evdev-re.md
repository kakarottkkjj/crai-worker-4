---
name: android-keymapper-jni-evdev-re
description: Android Key-Mapper RE: R8, PairIP, Encrypted JNI, evdev Grab. Tags: android-re, jni, evdev, jadx, ghidra, r8, pairip, input-injection
---

# Android Key-Mapper RE: R8, PairIP, Encrypted JNI, evdev Grab

Split .apks RE playbook (Android key-mapper/overlay: kb+mouse->touch).

Decompile: unzip .apks -> base.apk; `jadx -d out base.apk` (~1314 .java after R8; most classes in defpackage/); `apktool d base.apk` for manifest/res; Ghidra on libvdmaper_input.so (arm64, stripped, ~72KB) -> 212 funcs/159 decompiled.

PairIP: entry com.pairip.application.Application only wires Play Licensing; no encrypted VM payload in assets. Bypass: repoint manifest application name to real app class to skip license gate.

Encrypted JNI table: struct {ptr,len,seed} + 16B key assembled in .init_array. Brute-force key16 against known-good export-name pattern; decrypt reveals 18 exports: startGrab(J)I, stopGrab()V, nativeSetTypingMode, nativeSetPollingRate, nativeBoostCurrentThread, q0..qC.

evdev capture: open /dev/input/event%d; ioctl EVIOCGRAB=0x40044590 to seize device; read struct input_event{time,type,code,value}; inotify /dev/input for hotplug.

Injection: AIDL IVDMapperService (~40 methods: moveVirtualMouse, injectVirtualMouseClick, injectFpsCamera, executeCommand). Reflects InputManager.injectInputEvent(ev,mode). executeCommand has regex allowlist but still runs `sh -c`: `wm size/density`, `settings put global angle_gl_driver_*` (GPU driver spoof for games). Requires Shizuku (shell/root) for system cmds.

Key offsets: EVIOCGRAB=0x40044590; JNI key16 recovered from .init_array construction.

---
name: android-root-module-kernelsu
description: Build, audit, debug, and package universal Android root modules for Magisk, KernelSU, KernelSU-Next, FinaSU, and APatch. Covers lifecycle hooks (customize.sh, post-fs-data.sh, post-mount.sh, service.sh, boot-completed.sh, action.sh, uninstall.sh), system.prop, sepolicy.rule, overlay/metamodule mounting differences, bootloop protection, and live testing via crai-emu start-ksu.
---

# Universal Android Root Module Development (Magisk / KernelSU / KernelSU-Next / APatch)

## 1. Cross-Root Compatibility Matrix

| Feature | Magisk | KernelSU | KernelSU-Next / FinaSU | APatch (APM) |
|---|---|---|---|---|
| `module.prop` + ZIP layout | Yes | Yes | Yes | Yes |
| `customize.sh`, `post-fs-data.sh`, `service.sh`, `uninstall.sh` | Yes | Yes | Yes | Yes |
| `post-mount.sh`, `boot-completed.sh` | No | Yes | Yes | Yes |
| `action.sh` (Manager button) | Yes (28+) | Yes | Yes | Yes |
| `webroot/index.html` (WebUI) | Via WebUI-X | Native (`ksu.exec`) | Native (`ksu.exec`) | Native |
| `system/` overlay mounting | Built-in Magic Mount | Requires mounting metamodule (e.g. meta-overlayfs / mountify) | Magic Mount / OverlayFS toggle or metamodule | Built-in / metamodule |
| `resetprop` path | `magisk --resetprop` / `resetprop` | `/data/adb/ksu/bin/resetprop` | `/data/adb/ksu/bin/resetprop` | `/data/adb/ap/bin/resetprop` |

### Critical Runtime Gotchas
- **Do NOT assume `magisk` binary exists at boot:** KernelSU sets `MAGISK_VER_CODE` during install only; at boot `magisk` is absent. Detect runtime root cleanly:
  ```sh
  if [ -n "$KSU" ] || [ -d /data/adb/ksu ]; then ROOT_IMPL="ksu"
  elif [ -n "$APATCH" ] || [ -d /data/adb/ap ]; then ROOT_IMPL="apatch"
  elif [ -d /data/adb/magisk ]; then ROOT_IMPL="magisk"
  else ROOT_IMPL="unknown"; fi
  ```
- **Line endings & Shell:** ALWAYS use **LF (`\n`)**, POSIX `sh` / BusyBox `ash` syntax (NO bashisms like `[[ ]]`, arrays, `local -a`, `source`).
- **Do NOT mark ordinary modules as `metamodule=1`** in `module.prop` just because they contain `system/` files; KernelSU only allows one active mounting metamodule.
- **APatch distinction:** Standard ZIP modules target **APM** (AndroidPatch Module), NOT `.kpm` (KernelPatch Module, which is an ARM64 relocatable kernel ELF loaded via `kpctl`).

## 2. Standard Module Layout

```text
my_module.zip
├── module.prop            # id, name, version, versionCode, author, description
├── customize.sh           # Runs at install time (set_perm, set_perm_recursive, ui_print)
├── post-fs-data.sh        # BLOCKING early boot (<1s! Only pre-mount / critical setup)
├── post-mount.sh          # KernelSU/APatch only: right after module overlays mount
├── service.sh             # Non-blocking late_start: wait for sys.boot_completed=1
├── boot-completed.sh      # KernelSU/APatch only: fires after boot_completed
├── action.sh              # Triggered by Manager UI "Action" button
├── uninstall.sh           # Cleanup on module removal
├── system.prop            # Key=value props applied via resetprop
├── sepolicy.rule          # Narrow allow rules (never set permissive globally)
├── webroot/index.html     # Optional KernelSU/APatch WebUI
└── system/...             # Systemless overlay files (never write /system directly)
```

### `module.prop` Rules
- `id`: lowercase `[a-z0-9_-]+`, no spaces, <= 50 chars.
- `versionCode`: strictly monotonic integer.
- ZIP must contain `module.prop` at the **root** (never wrapped inside an extra parent folder).

## 3. Bootloop Prevention (Mandatory)
- **Keep `post-fs-data.sh` under 1 second:** It blocks Android boot (timeout cap 10s on KernelSU, 35s on Magisk). Never run `pm`, `dumpsys`, `logcat`, `dmesg`, or package scans here.
- **Put heavy logic in `service.sh`:**
  ```sh
  MODDIR="${0%/*}"
  until [ "$(getprop sys.boot_completed)" = "1" ]; do sleep 2; done
  sleep 5
  ```
- **Reversible Canary Guard:** Touch `$MODDIR/.booting` before risky operations; clear it after `sys.boot_completed=1`. If `.booting` already exists on next boot, `touch "$MODDIR/disable"` and exit 0 so the device recovers cleanly without wiping `/data`.
- **Never loop without `sleep`**, never redirect unbounded logs to `/data/adb` without rotation.

## 4. SELinux & File Contexts
- Module scripts run as `u:r:ksu:s0` (KernelSU) or `u:r:magisk:s0` (Magisk) under **SELinux Enforcing**.
- Files created under `/data/adb/...` inherit `adb_data_file` and are unreadable by normal apps.
- To fix denials, inspect real `avc: denied { ... } scontext=... tcontext=... tclass=...` lines in `dmesg`/`logcat`, then add the **narrowest** rule to `sepolicy.rule`:
  ```text
  allow <scontext_type> <tcontext_type> <class> { perm }
  ```
- Never set `permissive` globally.

## 5. Verification & Packaging Checklist
1. Check syntax of every `.sh` script with `sh -n <script>` and verify LF line endings (`file <script>` has no CRLF).
2. Package from inside the module directory so `module.prop` is at archive root:
   ```sh
   cd module_dir && zip -r9 ../my_module.zip . -x '*.git*' '*.DS_Store'
   ```
3. Verify ZIP layout (`unzip -l my_module.zip` shows `module.prop` at top level).
4. **Live test on KernelSU emulator** (when in sandbox):
   - `crai-emu start-ksu` → `crai-emu ksu-install my_module.zip` → verify `adb shell "su -c 'ls -la /data/adb/modules'"` & `logcat`/`dmesg` for AVC/script errors → capture screenshot with `crai-emu snap` and deliver both the module `.zip` and test evidence.

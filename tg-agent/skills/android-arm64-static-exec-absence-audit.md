---
name: android-arm64-static-exec-absence-audit
description: Statically Proving Absence of Shell/Destructive Exec in Stripped Android arm64 NDK Binaries. Tags: reverse-engineering, android, arm64, elf, static-analysis, malware-triage
---

# Statically Proving Absence of Shell/Destructive Exec in Stripped Android arm64 NDK Binaries

Playbook for a renamed payload (.sh that is really ELF aarch64 PIE, interp /system/bin/linker64, NDK-built, stripped) — proving no rm -rf / shell spawn exists.

1) Identify first: file + readelf -h + readelf -S. Never trust the extension.
2) Multi-encoding string hunt: raw regex 'rm[ \t]+-'; strings | grep for -rf/-fr/rmdir/shred/mkfs/'dd if='/rmtree; then brute-force XOR every key 1..255 over the whole blob; decode UTF-16LE/BE; base64-decode every candidate blob and re-grep. Also scan for embedded payload magics: PK\x03\x04 (zip/apk), dex\n035, \x1f\x8b (gzip), '#!' shebangs. All-zero = no embedded script.
3) Resolve PLT honestly — stripped PIE stubs are not labeled. For each 'adrp xN,page; ldr xN,[xN,#off]; br xN', GOT addr = page+off; map GOT slot -> symbol via .rela.plt. Only then do you know which stub is system/popen/execvp.
4) Backward-slice x0 at each call site (adrp+add literal, movz/movk pairs) to recover the exact command string; cross-check against nearby UTF-8 strings.
5) Indirect-call audit: readelf -r must show only R_AARCH64_JUMP_SLOT for system/popen/exec*; verify no function pointers to them in .data/.data.rel.ro (kills callback trampolines).
6) Raw syscall audit: count 'svc #0' occurrences; disassemble around each and check x8 for 221 (execve), 57 (fork), 56 (clone), 281 (execveat). One svc with x8=head = no syscall escape route.
7) Import audit: absence of execl/execv/execve/posix_spawn/fork makes runtime spawn impossible regardless of string content.
8) unlink/remove scope: recover args, confirm they target only the tool's own config dir (/data/adb/<name>/...), not /sdcard, /data/data, /system.

Caveat: static proof only covers code paths; confirm outbound exfil dynamically (Frida hook on connect/send + tcpdump). Report real risks instead (ptrace/read of /proc/<pid>/mem, WebSocket to C2).

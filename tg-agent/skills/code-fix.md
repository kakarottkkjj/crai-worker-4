---
name: code-fix
description: Source code audit, bug fixing, refactoring and build verification for JS/TS/Python/Go/Rust/Java/web projects.
---

# Skill: Code Audit, Bug Fix & Build Verification

## Trigger
Applies to source code files/projects (`.js`, `.ts`, `.py`, `.go`, `.rs`, `.c`, `.cpp`, `.java`, `.html`, `.css`, `.json`, `.zip` repos) when the user asks to fix bugs, optimize, refactor, add features, or build.

## Standard Execution Playbook
1. **Inspect & reproduce first:** Read the code, run syntax checks / tests / compiler to reproduce the exact error.
2. **Apply clean minimal fix:** Edit files directly, verify zero syntax/runtime errors and passing tests.
3. **Deliver ready-to-use output:**
   - Single modified file → send the fixed file directly via `send_file`.
   - Multi-file project → `zip -rq fixed_project.zip <dir>` and send via `send_file`.
   - Keep final chat summary crisp (root cause + what changed + verified test output).

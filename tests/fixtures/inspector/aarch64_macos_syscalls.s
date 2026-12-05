# Managed AArch64 Mach-O fixture for Inspector baselines.
# Target ABI: Darwin AArch64 (syscall entry `svc #0x80`, number in x16).
# Static analysis only; tests never execute it.
#
# Build (LLVM toolchain):
#   clang -target arm64-apple-macos -c aarch64_macos_syscalls.s -o aarch64_macos_syscalls.macho
#
# Instruction layout is deterministic. The object form is intentional: the
# inspector consumes Mach-O load commands and sections without requiring a
# libSystem-linked executable.
    .text
    .globl _start
_start:
    # site A: resolved -> write (4)
    mov x16, #4
    svc #0x80
    # site B: resolved -> exit (1)
    mov x16, #1
    svc #0x80
    # site C: no x16 write in the backward window -> unresolved
    nop
    nop
    svc #0x80
    # site D: a nonstandard immediate is not a Darwin syscall entry
    mov x16, #4
    svc #0

    .section __TEXT,__cstring
    .asciz "https://fixtures.invalid/mcp-writ/p6-baseline"
    .asciz "/etc/mcp-writ-fixture.conf"
    .asciz "MCP_WRIT_FIXTURE_ENV"

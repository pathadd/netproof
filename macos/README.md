# NetProof for macOS (source-only)

This directory is reserved for the macOS version of NetProof. The macOS version exists as a separate source-only project and will be imported here; no prebuilt macOS binary is published.

## Status

The macOS source tree has not yet been imported into this directory. This placeholder reserves `macos/` so the Windows and macOS distributions stay separated. When available, the macOS implementation will be distributed as pure source code to be built on macOS with the native Swift/Xcode toolchain. No prebuilt, signed, or notarized macOS binary is published here.

## Distribution rule

- macOS: source only, built by the user on macOS.
- Windows: portable prebuilt ZIP available from the repository's Releases page.

## Expected behavior

The macOS version is intended to follow the same product semantics as the Windows auditor: select a process tree, observe TCP/UDP/DNS/loopback activity during a bounded monitoring window, disclose any automatically included helper or local proxy roots, include a pre-existing TCP connection baseline, and report every observed connection as activity rather than silently returning zero.

# NetProof for macOS (source-only)

No macOS implementation is published in this repository yet. When available, it will be distributed as pure source code to be built on macOS with the native Swift/Xcode toolchain. No prebuilt, signed, or notarized macOS binary is published here.

## Status

The macOS source tree has not been imported into this directory yet; this directory currently contains only status notes.

## Distribution rule

- macOS: source only, built by the user on macOS.
- Windows: portable prebuilt ZIP available from the repository's Releases page.

## Planned behavior

The macOS version follows the same product semantics as the Windows auditor: select a process tree, observe TCP/UDP/DNS/loopback activity during a bounded monitoring window, disclose any automatically included helper or local proxy roots, include a pre-existing TCP connection baseline, and report every observed connection as activity rather than silently returning zero.

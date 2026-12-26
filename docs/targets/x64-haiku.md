# Haiku (x86-64)

Experimental: 64-bit x86-64 Haiku / Solace.

- Output: an x86-64 ELF executable dynamically linked only against Haiku's `libroot.so` (and `libnetwork.so` when
  sockets are used).
- Programs see FTLC's own C and C++ standard libraries; Haiku C++ kits (`libbe.so`, Interface Kit, etc.) cannot be
  linked.
- Thread-local storage uses a Haiku TLS slot allocated via `tls_allocate()` without overwriting `%fs`.
- The default CPU is Haswell (AVX2); pass `-march=x86-64` to target any x86-64 CPU.
- `-g`, `ftlc run`, `--diff-opt`, `-fhardened`, and `-fsanitize=undefined` work.
- No shared libraries, no other compilers' `.o`/`.a`/`.so` files.
- Build from source on Linux with `-DFTL_ARCH_X64 -DFTL_OS_HAIKU` (`target=x64-haiku`); see [build from source](../build.md).

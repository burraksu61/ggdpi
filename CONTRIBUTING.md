# Contributing to ggdpi

Thank you for your interest in contributing to **ggdpi**! Bug reports, ISP preset tuning, GUI improvements, documentation updates, and pull requests are all welcome.

## Reporting Issues

When opening an issue, please include:

- **Distribution & kernel version**: `uname -a`
- **Firewall version**: `nft --version` (or `iptables --version`)
- **Command & flags used**: e.g., `ggdpi --preset superonline --verbose`
- **Dry-run output**: `ggdpi <your flags> --dry-run`
- **Observed vs. expected behavior** (redact personal IPs or sensitive domains)

## Development Workflow

1. Fork the repository and create a branch:
   ```bash
   git checkout -b feat/my-improvement
   ```
2. Build with strict warnings and run unit tests + sanitizers:
   ```bash
   make clean
   make CFLAGS="-O2 -g -Werror"
   make test CFLAGS="-O2 -g -Werror"
   make test-asan
   python3 -m py_compile gui/ggdpi-gui
   ```
3. Verify Clang build as well if installed:
   ```bash
   make clean && make CC=clang CFLAGS="-O2 -g -Werror" && make test CC=clang CFLAGS="-O2 -g -Werror"
   ```
4. Open a Pull Request describing your changes and verification steps.

## Coding Standards

- **C Core**: Standard C11 (`-std=c11`) using POSIX + Linux UAPI headers only (zero third-party C libraries). Must compile cleanly with `-Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion -Wstrict-prototypes -Wmissing-prototypes -Werror`.
- **Safety**: Bounds-check every untrusted packet/Netlink offset; preserve TCP payload length on in-place `NF_ACCEPT` verdicts; never call `system()`/`popen()` for firewall rules (use `fork()` + `execvp()`).
- **GUI**: Python 3 + GTK4 + Libadwaita (`gui/ggdpi-gui`), zero external PyPI packages.
- **Tests**: Update `tests/test_ggdpi.c` whenever modifying packet processing, presets, CLI flags, or firewall rules.

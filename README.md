# a2UniRun

[![CI](https://github.com/ayushrajdev9-dev/a2UniRun/actions/workflows/ci.yml/badge.svg)](https://github.com/ayushrajdev9-dev/a2UniRun/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/Go-1.22%2B-00ADD8.svg)](https://go.dev/)
[![Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](#install)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

> **Made by [Ayush Rajdev](https://github.com/ayushrajdev9-dev)** · Founder & CEO @ A2Cloud

**`a2UniRun` is a universal cross-OS and cross-architecture binary inspector, backend router, runner, and MCP server in pure Go—built to run Linux, Windows, and macOS apps across `x86-64` and `arm64` through the fastest legitimate local backend.**

Instead of memorizing whether a binary needs `Rosetta 2`, `Wine`, `Darling`, `Box64`, `FEX-Emu`, `qemu-user`, `WSL2`, `Lima`, or `Docker`, hand any file to `a2UniRun`. It parses the raw **ELF / PE / Mach-O / Fat Universal** header bytes, probes your host CPU and virtualization flags (`KVM` / `HVF` / `WHPX`), picks the fastest available backend, explains exact install steps if missing, and executes it directly.

## Table of Contents

- [Compatibility Matrix](#compatibility-matrix)
- [Features](#features)
- [Install](#install)
- [Quickstart](#quickstart)
- [Connect via MCP](#connect-via-mcp)
- [Licensing & Safety Note](#licensing--safety-note)
- [Contributing](#contributing)
- [License](#license)

## Compatibility Matrix

| Host | Target OS / Arch | Primary Backend | Mode |
| --- | --- | --- | --- |
| **Linux** `amd64` / `arm64` | Linux cross-arch | `FEX-Emu` / `Box64` / `qemu-user` | Translation / User-emu |
| **Linux** `amd64` / `arm64` | Windows `x86_64` / `arm64` | `Wine64` / `Wine` / `QEMU` | Translation / VM |
| **Linux** `amd64` / `arm64` | macOS `Mach-O` | `Darling` | Translation layer (CLI) |
| **macOS** `arm64` | macOS `x86_64` | `Rosetta 2` (`arch -x86_64`) | Translation |
| **macOS** `amd64` / `arm64` | Linux `amd64` / `arm64` | `Docker` / `OrbStack` / `Lima` | Container / VM |
| **macOS** `amd64` / `arm64` | Windows `x86_64` | `Wine` / `Whisky` | Translation |
| **Windows** `arm64` | Windows `x86_64` / `x86` | Built-in Prism emulation | Translation |
| **Windows** `amd64` / `arm64` | Linux `amd64` / `arm64` | `WSL2` | VM |

Run `a2unirun matrix` for all 36 (`6 × 6`) combinations.

## Features

- **Zero external dependencies:** Pure Go standard library, compiles cleanly for Linux, macOS, and Windows (`amd64` & `arm64`).
- **Real binary header inspection:** Parses `ELF`, `PE/COFF`, `Mach-O` (32/64-bit, LE/BE), `Mach-O Fat Universal`, and shebang scripts straight from header bytes—never guesses by file extension alone.
- **Host capability prober (`a2unirun doctor`):** Detects CPU arch, `KVM`/`HVF`/`WHPX` flags, and installed backends on `PATH`.
- **Smart route planner (`a2unirun plan`) & runner (`a2unirun run`):** Picks the fastest installed backend or prints the exact install command.
- **Native MCP server (`a2unirun mcp`):** Exposes `host_status`, `inspect_binary`, `plan_execution`, and `matrix` to Claude Code, Antigravity, Codex, and Cursor.

## Install

```bash
git clone https://github.com/ayushrajdev9-dev/a2UniRun.git
cd a2UniRun
go build -o a2a2unirun ./cmd/a2unirun
```

## Quickstart

```bash
./a2a2unirun doctor
./a2a2unirun inspect ./some-app.exe
./a2a2unirun plan ./some-mac-cli
./a2a2unirun run ./some-binary -- --help
./a2a2unirun matrix
```

## Connect via MCP

```json
{
  "mcpServers": {
    "a2UniRun": {
      "command": "/absolute/path/to/unirun",
      "args": ["mcp"]
    }
  }
}
```

## Licensing & Safety Note

`a2UniRun` orchestrates legitimate open-source and OS-native translation layers (`Wine`, `Darling`, `Rosetta 2`, `Box64`, `FEX-Emu`, `QEMU`, `WSL2`, `Lima`, `Docker`). It does **not** bundle proprietary operating system images or bypass platform licensing (for example, macOS guest VMs are only licensed on Apple hardware).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), and [SECURITY.md](SECURITY.md).

## License

MIT © [Ayush Rajdev](https://github.com/ayushrajdev9-dev) · Founder & CEO @ A2Cloud

# Obsidian

.NET Assembly Protection Engine targeting .NET Framework 4.8 (C# 7.3) using `dnlib`.

## Solution Structure

- `src/Obsidian.CLI`: Command-line interface (`protect`, `inspect`, `help`).
- `src/Obsidian.Core`: Protection engine, processing context, configuration, diagnostics, and deterministic protection pipeline.
- `src/Obsidian.Protection`: Protection modules (`strings` authenticated string encryption).
- `src/Obsidian.Infrastructure`: `dnlib` assembly loading, writing, structural validation, runtime injection, path validation, and cryptographic helpers.
- `src/Obsidian.Runtime`: Minimal self-contained runtime helpers injected into protected assemblies.

## Usage

```text
Obsidian.exe protect <input> -o <output> --strings [--verbose]
Obsidian.exe inspect <input> [--verbose]
Obsidian.exe help
```

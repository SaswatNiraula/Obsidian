# Obsidian

.NET Assembly Protection Engine targeting .NET Framework 4.8 (C# 7.3) using `dnlib`.

## Solution Structure

- `src/Obsidian.CLI`: Command-line interface (`protect`, `inspect`, `help`).
- `src/Obsidian.Core`: Protection engine, processing context, configuration, diagnostics, and deterministic protection pipeline.
- `src/Obsidian.Protection`: Standalone protection modules:
  - `Strings`: Authenticated string encryption with per-build dynamic key derivation.
  - `Constants`: Type-aware integer and IEEE-754 floating-point constant encryption.
  - `Proxy`: Call-site proxy and cached delegate indirection.
  - `VM`: Stack-based IL virtualization (ported from [FreeDot](https://github.com/TheHellTower/FreeDot) by TheHellTower).
  - `Renaming`: Metadata-aware 8-character uppercase hex (`0123456789ABCDEF`) symbol & WinForms `.resources` renaming.
  - `Code`: Authenticated PE-section method body encryption.
- `src/Obsidian.Infrastructure`: `dnlib` assembly loading, writing, structural validation, runtime injection, path validation, and cryptographic helpers.
- `src/Obsidian.Runtime`: Minimal self-contained runtime decoders injected into protected assemblies.

---

## Quick Start: Build and Protect an `.exe`

### 1. Build Obsidian (Release)

```powershell
dotnet build Obsidian.sln -c Release
```

The CLI executable is output to:

```text
src\Obsidian.CLI\bin\Release\net48\Obsidian.exe
```

### 2. Protect Your Application

Copy Obsidian CLI (or invoke it from the repository root) and protect any `.NET Framework 4.8` `.exe` or `.dll`:

**Full protection (all 6 modules enabled):**

```powershell
.\src\Obsidian.CLI\bin\Release\net48\Obsidian.exe `
  protect "C:\path\to\YourApp.exe" `
  -o "C:\path\to\YourApp.Protected.exe" `
  --proxy --constants --strings --vm --rename --code --verbose
```

**Without `--code` or `--vm` (recommended if you specifically want to inspect the rewritten IL for strings, constants, proxies, and hex names in dnSpy):**

```powershell
.\src\Obsidian.CLI\bin\Release\net48\Obsidian.exe `
  protect "C:\path\to\YourApp.exe" `
  -o "C:\path\to\YourApp.ILInspect.exe" `
  --proxy --constants --strings --rename `
  --rename-map "C:\path\to\rename-map.json" --verbose
```

---

## CLI Options Reference

```text
Obsidian.exe protect <input> -o <output> [--strings] [--constants] [--proxy] [--vm] [--rename] [--code] [--overwrite] [--verbose]
Obsidian.exe inspect <input> [--verbose]
Obsidian.exe help
```

| Option | Description |
| --- | --- |
| `-i, --input <path>` | Input assembly path (`.exe` or `.dll`). |
| `-o, --output <path>` | Output protected assembly path. |
| `--strings` | Enable authenticated string encryption. |
| `--constants` | Enable integer and IEEE-754 floating-point constant encryption. |
| `--constants-all` | Include small integers (`-1`, `0`, `1`) and booleans. |
| `--constants-exclude <name>` | Exclude type or method name from constant encryption. |
| `--proxy` | Enable call proxy and delegate indirection. |
| `--proxy-coverage <1-100>` | Percentage of eligible call sites to proxy. |
| `--proxy-no-delegates` | Use direct proxies instead of cached delegates. |
| `--proxy-exclude <name>` | Exclude type or method name from proxy protection. |
| `--rename` | Enable metadata-aware hex symbol renaming (conservative). |
| `--rename-aggressive` | Also rename public `.dll` APIs and enum literals (compatibility risk). |
| `--rename-flatten` | Flatten eligible namespaces into the global namespace. |
| `--rename-seed <seed>` | Use deterministic seeded identifier generation. |
| `--rename-map <path>` | Write original-to-renamed symbol mapping JSON externally. |
| `--rename-exclude <pattern>` | Exclude symbol or wildcard pattern (e.g., `*MyModel*`). |
| `--code` | Enable PE-section method body encryption. |
| `--code-exclude <name>` | Exclude type or method name from code encryption. |
| `--vm` | Enable IL virtualization VM (based on [FreeDot](https://github.com/TheHellTower/FreeDot) by TheHellTower). |
| `--vm-exclude <name>` | Exclude type or method name from VM virtualization. |
| `--overwrite` | Allow overwriting the input assembly. |
| `-v, --verbose` | Show detailed diagnostics and protection metrics. |

---

## Opening the Protected `.exe` in dnSpy to Inspect the Encryption

Launch dnSpy directly on the protected executable (or drag and drop the `.exe` into dnSpy):

```powershell
dnSpy.exe "C:\path\to\YourApp.Protected.exe"
```

> **Tip:** Open **both** the original `.exe` and the protected `.exe` side by side in dnSpy (`File -> Open...`) to compare the metadata tree, decompiled C#/IL, and PE sections.

### 1. Metadata Tree & Hex Symbol Renaming (`--rename`)

In dnSpy's **Assembly Explorer** on the left:

- Namespaces, classes, WinForms `Form` subclasses, nested compiler closures (`<>c__DisplayClass...`), methods, fields, properties, events, parameters, and type/method generic parameters are renamed to **8-character uppercase hexadecimal identifiers** (for example `CAB9AFDF.876B588E::05C157B1`), matching the naming format used by Obsidian's injected runtime helpers.
- Under the **Resources** folder, WinForms `.resources` streams loaded by `ComponentResourceManager(typeof(Form))` are synchronized to `<HexNamespace>.<HexType>.resources` (while string-named resources such as `Properties.Resources` remain intact).
- Any type annotated with `[Obfuscation(Exclude = true)]` or matched by `--rename-exclude` keeps its original name (e.g., `MySampleApp.KeptContractType`).

### 2. Rewritten IL: Strings, Constants, and Call Proxies (`--strings --constants --proxy --rename`)

Switch dnSpy's code view dropdown from **C#** to **IL** (or view the decompiled C#) on an internal method.

**Before protection (`MySampleApp.Forms.CustomHelper::ComputeValue(System.Int32)`):**

```il
IL_0000: nop
IL_0001: ldarg.1
IL_0002: ldc.i4.7
IL_0003: mul
IL_0004: ldc.i4.3
IL_0005: add
IL_0006: stloc.1
IL_0007: ldloca.s V_1
IL_0009: call System.String System.Int32::ToString()
IL_000E: stloc.0
IL_000F: br.s IL_0011
IL_0011: ldloc.0
IL_0012: ret
```

**After `--proxy --constants --strings --rename` (`CAB9AFDF.876B588E::05C157B1(System.Int32)`):**

```il
IL_0000: nop
IL_0001: ldarg.1
IL_0002: ldc.i4.0
IL_0003: ldc.i4 -699855562
IL_0008: call System.Int32 B2291F99::AD6FA991(System.Int32,System.Int32)
IL_000D: mul
IL_000E: ldc.i4.1
IL_000F: ldc.i4 -1125527918
IL_0014: call System.Int32 B2291F99::AD6FA991(System.Int32,System.Int32)
IL_0019: add
IL_001A: stloc.1
IL_001B: ldloca.s V_1
IL_001D: call System.String 55BFA86F::FAE14C35(System.Int32&)
IL_0022: stloc.0
IL_0023: br.s IL_0025
IL_0025: ldloc.0
IL_0026: ret
```

What you see in dnSpy:
- **Constant Encryption (`B2291F99::AD6FA991`)**: Plaintext `ldc.i4.7` and `ldc.i4.3` are gone; each constant site receives an encrypted slot ID and site parameter decoded at runtime from the injected constant payload.
- **String Encryption (`099A521E::BD9CA3EB`)**: Plaintext `ldstr` operands are gone (replaced by obfuscated arithmetic computing the entry index/token and a call to the injected `StringDecoder` type).
- **Proxy Protection (`55BFA86F::FAE14C35`)**: Direct framework calls like `System.Int32::ToString()` are replaced with calls to hex-named proxy helpers and cached delegate fields in injected holder types.

For example, a string-concatenation method (`Greet(string)`) transforms into:

```il
IL_0000: nop
IL_0001: ldc.i4.6
IL_0002: ldc.i4 1334926375
IL_0007: ldc.i4 711064809
IL_000C: mul
IL_000D: ldc.i4 326387746
IL_0012: xor
IL_0013: call System.String 099A521E::BD9CA3EB(System.Int32,System.Int32)
IL_0018: ldarg.1
IL_0019: call System.String 55BFA86F::69620BDC(System.String,System.String)
IL_001E: stloc.0
IL_001F: br.s IL_0021
IL_0021: ldloc.0
IL_0022: ret
```

### 3. IL Virtualization (`--vm`)

When `--vm` is enabled, eligible method bodies are replaced with an inlined bytecode interpreter dispatch loop (credited to [TheHellTower / FreeDot](https://github.com/TheHellTower/FreeDot)), adapted with Obsidian's 8-character hex identifiers:

- Each converted method executes from an encoded RVA bytecode program via a randomized variable-length key balanced dispatch tree.
- Primitive locals/arguments and evaluation stack slots live in a randomized `localloc` memory frame alongside an `object[]` slot table, while calls and references dispatch through `calli` thunk tables.
- When combined with `--code`, both the interpreter loops and their RVA program tables are further encrypted inside randomized PE sections.

### 4. PE-Section Method Body Encryption (`--code`)

When `--code` is also enabled:

1. Expand **`PE -> Sections`** in dnSpy's Assembly Explorer: you will see randomized extra PE sections (e.g., `P12DLIRG`, `QLE9I9W3`, `6EA9HIFC`) alongside `.text`, `.rsrc`, and `.reloc` holding encrypted method bodies and runtime metadata.
2. Expand **`<Module> -> .cctor`** in dnSpy: the module constructor invokes the injected native/runtime loader (e.g., `call System.Void EE2523D0::23AE68C7()`) to decrypt method bodies in memory on startup.
3. Click encrypted application methods in dnSpy: their static `.text` IL bodies have been stripped/replaced with empty stubs, so static decompilation no longer shows the original method logic.

---

## Credits & Acknowledgments

- **[TheHellTower / FreeDot](https://github.com/TheHellTower/FreeDot)** — Virtual Machine (`--vm`) bytecode compiler, inline interpreter loop, `calli` thunk table architecture, and exception runtime ported and adapted for Obsidian.
- **[dnlib](https://github.com/0xd4d/dnlib)** — .NET metadata and IL manipulation library.

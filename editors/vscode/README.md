# XTCE 1.2 Language Server for VS Code

Zero-dependency Visual Studio Code extension for OMG XTCE 1.2 XML mission databases, backed by `xtce lsp` from [`xtce-rs`](https://github.com/RustSpaceLab/xtce-rs).

## Features

- **Real-time diagnostics** (`textDocument/publishDiagnostics`): validates XML structure, container inheritance, bit-layout compilability, and dangling parameter/type/container references as you type.
- **Hover cards** (`textDocument/hover`): displays parameter types, bit widths, byte order, enumerations, container inheritance, and telecommand metadata.
- **Go to Definition** (`textDocument/definition`): jumps directly to `<Parameter>`, `<*ParameterType>`, `<SequenceContainer>`, and `<MetaCommand>` declarations.
- **Outline / Document Symbols** (`textDocument/documentSymbol`): populates the VS Code Outline view with containers, parameters, and telecommands.
- **Context-aware Completion** (`textDocument/completion`): suggests parameter types inside `parameterTypeRef="..."` / `argumentTypeRef="..."`, containers inside `containerRef="..."`, and parameters inside `parameterRef="..."` / `argumentRef="..."`.

## Prerequisites

Install the `xtce` CLI binary (which provides `xtce lsp`):

```bash
cargo install xtce-cli
```

Or build from the workspace root:

```bash
cargo build --release -p xtce-cli
```

## Installation

Because this extension has **zero npm runtime dependencies**, no `npm install` step is required.

### Option 1: Local symlink into VS Code extensions

```bash
ln -s "$(pwd)/editors/vscode" ~/.vscode/extensions/rustspacelab.xtce-lsp-0.2.2
```

Restart VS Code (or run **Developer: Reload Window**).

### Option 2: Extension Development Host

1. Open `editors/vscode` in VS Code.
2. Press `F5` to launch an Extension Development Host window.
3. Open any `*.xtce.xml`, `*.xtce`, or XTCE `*.xml` file containing `<SpaceSystem>`.

### Option 3: Package as a `.vsix`

```bash
cd editors/vscode
npx @vscode/vsce package
code --install-extension xtce-lsp-0.2.2.vsix
```

## Settings

| Setting | Default | Description |
| --- | --- | --- |
| `xtceLsp.executablePath` | `"xtce"` | Path to the `xtce` CLI binary used to launch `xtce lsp`. |
| `xtceLsp.trace.server` | `"off"` | Traces JSON-RPC messages (`off`, `messages`, `verbose`) in the **XTCE LSP** output channel. |

## Supported Files

- Files ending in `.xtce.xml` or `.xtce` (registered under language ID `xtce-xml`).
- Standard `.xml` files containing a `<SpaceSystem>` definition.

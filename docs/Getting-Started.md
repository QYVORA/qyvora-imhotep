# Getting Started with IMHOTEP

Offline cloud snapshot security analysis. IMHOTEP is a **one-shot CLI** — run one command in your terminal and it prints results and exits.

## 5-Step Quick Start

1. **Install `imhotep`** using the repository installer (`./install.sh` on Linux/macOS or `./install.ps1` on Windows), or build with Go (`go build ./cmd/imhotep` / `go build .`).
2. **Verify the binary** by running `imhotep version`.
3. **Check available commands** with `imhotep --help`.
4. **Run your first command (safe example):**
   ```sh
   imhotep recon assess --sim --profile quick
   ```
5. **Save machine-readable output** for reports or QYVORA AI using `-o json` (or `--format json`) and `--events stderr`.

## Real `--help` Output (excerpt)

```text
_           __          __
   (_)___ ___  / /_  ____  / /____  ____
  / / __ `__ \/ __ \/ __ \/ __/ _ \/ __ \
 / / / / / / / / / / /_/ / /_/  __/ /_/ /
/_/_/ /_/ /_/_/ /_/\____/\__/\___/ .___/
                                /_/


  Offline cloud snapshot analysis framework — QYVORA OffSec
  https://qyvora.org
  Built in Tamale, Ghana

imhotep analyzes offline cloud snapshots and deterministic simulations for IAM, storage, network, container, secret and misconfiguration risk. Live provider collection is not implemented and is refused honestly.

Commands follow the shared tier grammar
imhotep <tier> <module> [<action>] [target] [flags], where the tier is one of
recon, exploit, or report. Run it with no arguments to print this help;
assessment is one-shot.

Usage:
  imhotep [flags]
  imhotep [command]

Examples:
  imhotep recon assess --sim
```

## Example Output (excerpt)

```text
```

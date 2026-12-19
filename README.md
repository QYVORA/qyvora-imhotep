<p align="center">
  <img src="assets/imhotep.png" alt="IMHOTEP" width="240">
</p>

# Imhotep

> **Offline cloud snapshot analysis framework.**
> A one-shot CLI for cloud security assessment: IAM, storage, network,
> container and secret exposure plus misconfigurations — from recorded
> snapshots, with no live provider access.

[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

## Readiness

**BETA.** Imhotep analyzes offline cloud snapshots, refuses live provider collection, and redacts secrets at collection time. Implementation exists for exploration/testing but has not received final production-readiness approval. Its owner classification is `BETA` in the [Product Registry](../../../../knowledge/qyvora-docs/07-products/PRODUCT-REGISTRY.md); shipped implementation and tags do not promote it to `AVAILABLE`.

## Overview

Imhotep is QYVORA's cloud security assessment framework for **offline
cloud snapshots** and deterministic simulations. It runs as a one-shot CLI
and produces evidence-backed findings with transparent risk scoring. **Live
provider collection is not implemented and is refused honestly**; secret
material is redacted at collection time.

- **One workflow, one surface** — every assessment runs through the one-shot
  CLI.
- **Deterministic `--sim`** — fixed dataset exercises every rule, no
  provider account required, CI-ready.
- **Offline only** — reads only the snapshots you explicitly provide;
  provider APIs are never contacted.
- **Redaction first** — secret values are redacted and never stored or
  printed.
- **Status** — shipped at v0.1.0 (Go 1.26+, MIT).

## Installation

```sh
git clone https://github.com/QYVORA/qyvora-imhotep.git
cd qyvora-imhotep
make build
sudo make install          # /usr/local layout (root)
make install-user          # ~/.local layout (no root)
```

Or build the single static binary directly with the Go toolchain:

```sh
go build ./cmd/imhotep
```

No release assets are published yet; `imhotep updates` installs release
builds once the first verifiable release exists.

## Quickstart

Full assessment, no input required, deterministic:

```sh
imhotep assess --sim       # risk 100/100 (critical)
```

Generate a sample cloud snapshot and assess it:

```sh
imhotep snapshot --sim
imhotep assess snapshot.sim.json
```

The interactive console is retired and unavailable in this release. The
per-tool TUI is excluded from builds (`//go:build ignore`) per Decision D1 (2026-12-19): frameworks are one-shot CLIs and the interactive TUI belongs exclusively to qyvora-ai; a bare invocation prints
CLI usage. Use the one-shot commands above.

Machine-readable output:

```sh
imhotep capabilities -o json
imhotep assess -o json
imhotep report -o json
```

## Commands

```
assess        run the analysis pipeline against a snapshot or simulation
capabilities  print the machine-readable capability contract
evidence      inspect the latest assessment evidence
findings      inspect the latest assessment findings
providers     list supported cloud providers and their status
report        render the latest assessment report from disk
rules         list the registered analysis rules
snapshot      generate a deterministic sample cloud snapshot
target        manage assessment targets (snapshot files and simulation)
updates       check for and install verified releases
version       print version and build metadata
```

Global flags: `-o/--output`, `-q/--quiet`, `--no-color`.

## Analysis rules

```
IAM-001  Wildcard action granted                             high
IAM-002  Wildcard resource scope                             high
STG-001  Publicly readable storage                           high
STG-002  Publicly writable storage                        critical
STG-003  Unencrypted storage at rest                        medium
NET-001  Administrative port exposed to the internet         high
NET-002  Publicly accessible database                     critical
NET-003  Publicly exposed compute workload                   high
DBE-001  Unencrypted database at rest                       medium
CNT-001  Privileged container capability                     high
CNT-002  Host network namespace                             medium
CNT-003  Immutability-breaking image tag                      low
CNT-004  Container runs as root                             medium
SEC-001  Hardcoded secret material                         critical
```

## Capabilities

`imhotep capabilities` prints the machine-readable contract. The
deliberate boundary: `cloud.live` (live provider API collection) is
disabled — **snapshot-driven analysis only; provider SDKs are not wired
up**.

## Documentation

- **[`docs/README.md`](docs/README.md) — the documentation index.** It lists what is
  actually written, and names every zero-byte placeholder file explicitly so
  nothing empty is cited as documentation.
- Pipeline stages, analysis rules and risk scoring: the tool's own
  `capabilities` output, `docs/README.md`, and the QYVORA product overview.
- Cross-project contracts: the QYVORA tool output spec and ecosystem doc.

> **Documentation gap.** This repository still has zero-byte placeholder
> files (including `LICENSE` and `NOTICE`). `docs/README.md` names them all.

## Support

See [SUPPORT.md](SUPPORT.md). Report issues on GitHub.

## About QYVORA

**QYVORA is an African cybersecurity company — built in Tamale, Ghana, serving the
whole continent.** Its mission is to build Africa's strongest cybersecurity
ecosystem and develop the talent to run it.

Imhotep is part of a fourteen-framework open-source offensive security toolkit. The
frameworks are unrestricted free software, published for defenders and researchers
across Africa and beyond.

- Company and services: https://qyvora.org
- All frameworks: https://github.com/QYVORA

## Contact

QYVORA OffSec — Tamale, Ghana
Website: https://qyvora.org · Security/Support: qyvorasec@gmail.com

## License

[MIT](LICENSE)

**Authorized use only.** Analyze cloud snapshots you are authorized to
evaluate; provider APIs are never contacted and secret values are never
stored or printed.

## CI pre-push checks

Run these from the repository root before pushing (they mirror `.github/workflows/ci.yml`):

```sh
test -z "$(gofmt -l .)"
go vet ./...
go test ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build ./...
```

CI needs the repository secret `QYVORA_CI_TOKEN` (fine-grained PAT or GitHub App token with read access to the private QYVORA Go module repositories). Without it the private-module preflight step fails with an explicit message.

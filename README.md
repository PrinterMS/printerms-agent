# PrinterMS Agent

[PrinterMS](https://printerms.com) helps copier and printer dealers manage their customers' machines and bill them by page count.

The agent runs on one computer in a customer's network. It finds the printers, reads their page counters, toner levels and faults, and sends them to PrinterMS over HTTPS. It scans nothing until PrinterMS approves the installation.

[docs.printerms.com/agent](https://docs.printerms.com/agent/en/) covers installation, settings, updates and removal.

## What it does on your network

The agent starts every connection itself and never listens for one.

| Traffic | Port | When |
|---|---|---|
| HTTPS to `api.printerms.com` | TCP 443 | Always |
| SNMP reads from printers | UDP 161 | Discovery and every reading |
| IPP reads from printers | TCP 631 | When SNMP is not enough, unless you turn it off |
| mDNS queries | UDP 5353 | During discovery, unless you turn it off |
| WS-Discovery probes | UDP 3702 | Only if you turn it on |

- It only reads. It never prints, never changes a printer setting and never opens the raw print port, TCP 9100.
- It probes only the address ranges set in PrinterMS or in `agent.json`.
- It sends data only to an API under `printerms.com`, over TLS 1.2 or later, unless `agent.json` allows another server. Updates download from `agent.printerms.com` or GitHub.
- The tests in `internal/boundary` fail if the code breaks any of these rules.

[Firewall and egress](https://docs.printerms.com/agent/en/network-security/egress/) lists every destination.

## What it sends

From each printer it sends identity (serial number, make, model, firmware, IP and MAC address), page counters, supply levels, status and faults. About its own computer it sends the host name, operating system, agent version and a regular heartbeat.

It never reads documents, print jobs, print history, users, address books or network settings, and SNMP credentials never leave the computer.

You can check this yourself:

- `printerms-agent --dry-run` prints everything it would send, and sends nothing.
- The `ledger` folder in the data folder keeps a copy of every request, with secrets removed, for 30 days.
- [`data-dictionary.json`](data-dictionary.json) lists every field it can send, and [`capabilities.json`](capabilities.json) every request it can make.

An organization can opt in to [evidence readings](https://docs.printerms.com/agent/en/network-security/evidence/), which read more printer tables within the same limits. An empty `collection.channels` list in `agent.json` turns them off on that computer. [Data collected](https://docs.printerms.com/agent/en/network-security/data-collected/) has the full list.

## Where it runs

| Platform | Versions | Runs as |
|---|---|---|
| Windows | 10, 11, Server 2016 or later, x64 | `NT SERVICE\printerms-agent` |
| Linux | x86-64 and ARM64 with systemd | The `printerms-agent` user |
| macOS | 13 or later, Intel and Apple silicon | The hidden `_printerms` user |
| Docker | `linux/amd64` and `linux/arm64` | A non-root user |

The service itself has no administrator rights. Separate helpers with higher rights handle updates and removal.

## Updates

The agent installs only a release signed by two of PrinterMS's three update keys, each an Ed25519 and ML-DSA-65 pair. It checks the file's size and SHA-256, and on Windows its Authenticode signature, waits 24 hours, and rolls back a version that fails its health check. Signed device definitions follow the same rule and can never carry code or addresses.

`updates.mode` in `agent.json` lets you update automatically, only on request, or with your own tools. The Docker image never updates itself.

## Build and verify

```sh
go build ./cmd/printerms-agent      # a local build, which never self-updates
scripts/build.sh 2.1.0 out          # the five release binaries, unsigned
```

Each [release](https://github.com/PrinterMS/printerms-agent/releases) publishes the SHA-256 sums of its unsigned binaries, and the [`verify-release`](.github/workflows/verify-release.yml) workflow rebuilds it and compares them. [VERIFYING.md](VERIFYING.md) shows how to check a release yourself. Releases before v2.1.0 are in [PrinterMS/agent-releases](https://github.com/PrinterMS/agent-releases), without source.

## Licence, security and contributions

The source is under the [Functional Source License, FSL-1.1-ALv2](LICENSE.md). You may use, change and share it for anything except a competing product, and running the agent in your own network is allowed. Each version becomes Apache 2.0 two years after its release. The licensor is Sziráki Márton e.v.

Report vulnerabilities privately to security@printerms.com, as [SECURITY.md](SECURITY.md) describes. Issues are welcome. Code contributions are not accepted during v2.x ([CONTRIBUTING.md](CONTRIBUTING.md)).

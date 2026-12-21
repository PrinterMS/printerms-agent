# Contributing

PrinterMS develops the agent in a private repository. At each release, this repository receives one commit whose files are the agent folder of that repository at the release tag, byte for byte.

## Issues

Issues are welcome. Open one for a bug in the agent or its installers, a printer that the agent does not find or reads wrongly, or an error in the documentation.

A useful issue includes:

- The agent version, from `printerms-agent --version`.
- The operating system and how you installed the agent.
- For a printer problem, the printer's manufacturer, model and firmware.
- What you expected, what happened, and the relevant lines of the agent log.

Issues are public. Before you post, remove device tokens, activation codes, SNMP community strings and passphrases, and any host names, addresses or serial numbers that you do not want to publish. Do not attach the agent's data folder.

Report a vulnerability by email as [SECURITY.md](SECURITY.md) describes, not in an issue. Send questions about a PrinterMS account, activation or billing to support@printerms.com.

## Code contributions

PrinterMS does not accept outside code contributions during v2.x, and does not merge pull requests here. Each release replaces the whole tree of this repository, so a change merged here would not reach the next release. If you have a fix, describe the problem and your fix in an issue.

When contributions open, every commit will need a sign-off under the [Developer Certificate of Origin](https://developercertificate.org/). The sign-off is a `Signed-off-by: Your Name <you@example.com>` line, which `git commit -s` adds. With it, you certify that you have the right to submit the change under the project's licence.

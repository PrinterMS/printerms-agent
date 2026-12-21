# PrinterMS agent changelog

Every release of the PrinterMS Agent, newest first. Short Hungarian notes for customers are in [`update-notes/`](update-notes/). The [public changelog page](https://docs.printerms.com/agent/en/releases/changelog/) shows only the `Added`, `Changed`, `Fixed` and `Removed` lines, so a change that customers can see uses one of these four labels. Other labels, such as `Internal`, record build, test, tooling and release changes. PR numbers refer to the private repository where PrinterMS develops the agent.

Version numbers follow these rules:

- MAJOR means you must act by hand, for example reinstall the agent, open a new firewall rule or move off a dropped operating system.
- MINOR means the agent does or reads something new, such as a new data field, printer collector, remote command, protocol field, port, destination or signing key.
- PATCH means fixes only, with no new data, capability, protocol field or network behaviour.

A release that widens the capability manifest, `capabilities.json` and `data-dictionary.json`, cannot be a PATCH, and its `Disclosure impact:` line cannot be `none`.

Each release section has this shape:

```text
## vX.Y.Z (YYYY-MM-DD)

- Added / Changed / Fixed / Removed: one line per change, with the PR number.
- Protocol and capabilities: new or changed wire fields and heartbeat capabilities, or "none".
- Requires: the PrinterMS service changes that must be deployed first, or "nothing".

Capability manifest: sha256:... (only when the manifest changed since the previous stable release)
Disclosure impact: none | what the customer security notice must add.
```

`## Unreleased` collects changes until the next release, which renames it.

## Unreleased

- Changed: the collection boundary keeps to security notice 1.26 (ADR 0736). Inside a printer's own enterprise number, evidence surveys and device walks read only the manufacturer branches listed in boundary V1, which `capabilities.json` now publishes, and a manufacturer without a list gets none. Evidence reads them only after Printer-MIB has answered, also on a resumed survey. `sysDescr` is normalized, cut to 255 bytes and withheld whole when it holds an address, a hostname or a path; the manufacturer, model and firmware in an evidence reading's device header follow the same rule and are cut to the server's limits, so one long manufacturer text no longer makes the server refuse the whole batch. A text with a Windows drive path or a Unix path of two or more segments is withheld like an address, in evidence and in the legacy supply, status and alert texts. A read plan can only narrow the compiled daily read: a selector outside it, an IPP name outside the daily list, a cadence below 24 hours and a resurvey request are dropped and counted in `evidence_plan_rejected`. `--dry-run` no longer creates `evidence-label.key`; without one it uses a temporary key and says so in `label_key_note`, and `--explain-labels` lists every evidence fingerprint next to its local text. Protocol and capabilities: `boundary.manufacturer_branches` in the capability manifest; plans keep their wire format. Requires: nothing. Disclosure impact: none beyond notice 1.26.
- Added: the agent's source is public at https://github.com/PrinterMS/printerms-agent under FSL-1.1-ALv2, one commit per release. Anyone can rebuild the five release binaries byte for byte, every release publishes the SHA-256 sums of its unsigned binaries, and a public workflow rebuilds each release and compares them. Protocol and capabilities: none. Requires: nothing. Disclosure impact: security notice 1.26 states that the source is public under FSL-1.1-ALv2 from 2.1.0.
- Fixed: on Windows, an agent that was uninstalled and installed again keeps its uninstaller after the next restart. Before, the uninstaller scheduled its own file for deletion at the restart under its installed name, and the restart deleted the new installation's copy, so removal from Windows Settings and the tray's service restart stopped working. An installation that already lost the file gets it back when Setup repairs it. Protocol and capabilities: none. Requires: nothing. Disclosure impact: none.
- Fixed: a device walk that hits both the SNMP walk size limit and the 12,000-value cap on the same root lists that root once in `truncated_roots` and in the walk notes, in walk order. Protocol and capabilities: none. Requires: nothing. Disclosure impact: none.
- Fixed: `--check` and `--dry-run-hosts` expand an IPv4-mapped range such as `::ffff:10.0.0.0/120` to the same hosts as its IPv4 range, without the network and broadcast addresses. Protocol and capabilities: none. Requires: nothing. Disclosure impact: none.
- Fixed: a heartbeat whose unidentified printer has the same manufacturer, model and firmware text is checked against each field's own length limit. Before, only the firmware limit applied. Protocol and capabilities: none. Requires: nothing. Disclosure impact: none.
- Internal: validation errors for counters, agent health counts, fixtures and IPP supply rows name the same field on every run, fixture verification failures print values instead of pointer addresses, and ipp-usb connectors that differ only in port are listed in port order. Protocol and capabilities: none. Requires: nothing. Disclosure impact: none.
- Internal: the code is cleaned for the public repository, with no change in behavior: dead code, one-caller wrappers and duplicated helpers are removed, names say what they hold, and golden files pin every read path's output for 68 generated printer fixtures, so a change in output fails the tests. Protocol and capabilities: none. Requires: nothing. Disclosure impact: none.
- Internal: on Windows the open outbound ledger part can be read while the agent writes it, and `capabilities.json`, `data-dictionary.json`, `internal/evidence/manifest_gen.go` and the embedded `internal/boundary/vocabulary.txt` keep LF line endings on a Windows checkout, so the capability check passes there (#775). Protocol and capabilities: none. Requires: nothing. Disclosure impact: none.
- Changed: Go dependencies updated: `golang.org/x/net` 0.65.0, `golang.org/x/sys` 0.51.0, `golang.org/x/mod` 0.44.0, `golang.org/x/text` 0.45.0, `go.etcd.io/bbolt` 1.5.1, `github.com/wailsapp/wails/v2` 2.17.3 (Dependabot #751, #780). No behavior change. Protocol and capabilities: none. Requires: nothing. Disclosure impact: none.
- Internal: the telemetry batch type carries the optional `evidence` list of evidence wire v1, so it stays identical to the backend's type (#772). This agent never fills it. Protocol and capabilities: none in use. Requires: nothing. Disclosure impact: none.
- Internal: the staging channel moves from `https://api.staging.printerms.com` (Cloud Run domain mapping) to `https://api-staging.printerms.com` (Cloudflare API edge, ADR 0658, issue #740). `PrinterMS-Agent-Setup-Staging.exe` is built for and accepts only the new origin, and refuses to update an installation bound to the old one, so staging test machines are reinstalled after this release (runbook in `infra/staging/README.md`). The production Setup, origin and agent behaviour are unchanged. Protocol and capabilities: none. Requires: nothing. Disclosure impact: none.
- Internal: the heartbeat health type carries the evidence-program capability fields (`evidence_protocol`, `boundary_version`, `collection_channels`, `collection_flags`, `ledger_state`, `evidence_plan_id`, `evidence_plan_rejected`, `evidence_outbox_full`), so it stays identical to the backend's type. This agent never sends them. Protocol and capabilities: none in use. Requires: nothing. Disclosure impact: none.
- Internal: the protocol package carries the evidence plan (`GET /api/v1/dca/evidence-plan`) and the heartbeat answer's evidence fields (`evidence`, `evidence_plan_digest`, `collection.legacy_counters`), so they stay identical to the backend's types. This agent does not use them yet. Protocol and capabilities: none in use. Requires: nothing. Disclosure impact: none.

- Added: collection boundary version 1 (`internal/boundary`, `docs/adr/0645-agent-collection-boundary-v1.md`). It names the allowed and denied OID roots, the read-only SNMP and IPP operations, the printer ports and the request budgets. Device walks, unidentified-printer walks and `--walk-device` enforce it. The legacy counter, supply, status and discovery reads only audit it: they log and count what it would block and read exactly as before, so every legacy counter value stays byte-identical. IPP never dials TCP 9100. Protocol and capabilities: heartbeat health `boundary_version` (1), `collection_channels`, `collection_flags` and `ledger_state`; `evidence_protocol` stays unset. Requires: nothing; a backend without these fields ignores them, and B-CAP stores them only with `evidence_protocol`. Disclosure impact: the heartbeat also reports the boundary version, the enabled evidence channels, the four collection switches and whether the outbound ledger is on.
- Added: local switches `collection.channels`, `collection.enterprise_subtree`, `collection.labels`, `collection.survey`, `collection.max_snmp_requests_per_second`, `collection.report_printer_address` and `ledger.enabled`, `ledger.max_mb`, `ledger.max_days`, `ledger.required`, each with a `DCA_COLLECTION_*` or `DCA_LEDGER_*` environment variable. The cloud cannot override them. `collection.enterprise_subtree: false` keeps device walks to the standard printer MIBs; `collection.report_printer_address: false` leaves the printer IP address out of every reading and drops the address-keyed list of printers without a serial. The other collection switches govern only the evidence collector of a later release. Protocol and capabilities: see the boundary line. Requires: nothing. Disclosure impact: a site can switch off the printer address and the enterprise subtree locally.
- Changed: the shared string rules (`docs/adr/0646-agent-string-rules.md`) mask a serial-shaped token inside supply names, status detail and alert descriptions with `#` before any batch leaves, and send `#` alone for a text that looks like an address or a phone number. This fixes supply names that carried a cartridge serial. A supply whose name held a serial is renamed once (for example `Black Toner S/N :#`), and two names that mask to the same text get ` (2)`. Counter, capability and shadow counter batches are untouched and byte-identical. The evidence label key `data_dir/evidence-label.key` is created at start and never leaves the computer. Protocol and capabilities: none. Requires: nothing. Disclosure impact: supply, status and alert texts are masked before they leave the network.
- Changed: device walk profile 6 drops every boundary deny root and redacted-class OID (host partitions, file systems, sysContact, sysName, sysLocation among them) and masks non-identity text with the shared string rules. Whole numbers, versions and hex values stay as read. Protocol and capabilities: walk `profile_version` 6. Requires: nothing. Disclosure impact: device walks send less.
- Added: the outbound ledger (`internal/ledger`, `docs/adr/0647-agent-outbound-ledger-and-capability-manifest.md`) writes the body of every request the agent sends to `data_dir/ledger` before it is sent, with its SHA-256 and the result. Enrollment codes, install tickets and tokens read `[redacted]`. Closed days are gzipped and pruned by `ledger.max_mb` and `ledger.max_days`; `ledger.required` holds every send while the ledger cannot be written. Protocol and capabilities: heartbeat `ledger_state` (`on`, `off`, `degraded`). Requires: nothing. Disclosure impact: a local record of everything sent, which the site owns.
- Added: `--dry-run` with `--dry-run-hosts` and `--explain-labels` collects once, prints the heartbeat and every queued request body the agent would send, sends nothing and leaves the data folder untouched. Protocol and capabilities: none. Requires: nothing. Disclosure impact: none.
- Internal: `agent/capabilities.json` (with its sha256 digest) and `agent/data-dictionary.json` are generated by `go run ./cmd/printerms-agent-capabilities`, which also prints a widened or narrowed diff between two releases with `-diff OLD NEW`. Tests fail when a new outbound field, endpoint, OID root or switch is missing from them, and `internal/boundary/gates_test.go` refuses SNMP writes, IPP operations other than Get-Printer-Attributes, direct SNMP dials, TCP 9100 and PJL literals, new listeners and new `os/exec` users. No behaviour change.
- Added: the evidence collector (`internal/evidence`, `docs/adr/0648-agent-evidence-collector.md`). While the server switches evidence on, the agent reads each identified printer after its counter poll, inside collection boundary version 1: a weekly survey of the standard printer MIBs and the printer's own enterprise subtree (paced at 10 requests a second, at most 3,000 values and 180 seconds a pass, 2 printers at once, resumed from a cursor and stopped when the printer goes silent) and a daily narrowed read, plus IPP Get-Printer-Attributes values. Every value leaves typed and classed: numbers and OIDs as read, serial and MAC as identity, other text only as a masked vocabulary label or a keyed hash, everything else redacted. Each reading records what was read, skipped or cut, and whether the life counters held still. The legacy counter read is unchanged and its values stay byte-identical. Protocol and capabilities: telemetry kind `evidence` (at most 8 readings, 3 MiB, gzip); heartbeat `evidence_protocol` 1 when `collection.channels` is not empty, with `evidence_plan_id`, `evidence_plan_rejected` and `evidence_outbox_full`. Requires: a backend that accepts the `evidence` kind and sends the switch (ADR 0640, 0641); an older backend never switches it on. Disclosure impact: security notice 1.26 must describe the evidence readings (typed SNMP and IPP values, coverage records, label hashes, the printer address unless opted out) and that the server switches them per agent.
- Added: the evidence switch and read plan (`docs/adr/0649-agent-evidence-switch-plan-and-outbox.md`). Heartbeat and config answers carry `evidence` and `evidence_plan_digest`; switching off deletes unsent readings and survey state. The plan comes from `GET /api/v1/dca/evidence-plan` with an ETag, is recorded in the outbound ledger, can only narrow what the boundary and the local switches allow, and keeps the compiled cadence floors; a malformed, expired or mismatched plan falls back to the compiled default. `collection.legacy_counters: false` drops only the legacy counters batch. Evidence has its own outbox share (400 batches, 64 MiB) and drains after counters. `--dry-run` includes one evidence reading per printer. Protocol and capabilities: see the collector line. Requires: nothing beyond the collector line. Disclosure impact: covered by notice 1.26 with the collector line.

- Fixed: an agent built without a model-definition trust root, such as a build from source, no longer crashes when it identifies its first printer. Release builds always carry the trust root and were not affected. Protocol and capabilities: none. Requires: nothing. Disclosure impact: none.
- Internal: the release check (`scripts/agent-version-check.sh`) fails a tag whose committed capability manifest differs from what its code generates, a PATCH that widens a capability, and a stable release whose changelog section lacks the `Capability manifest:` digest line when the manifest changed or says `Disclosure impact: none` for a widening (`docs/adr/0655-agent-release-gates-capability-diff-and-egress.md`). Agent CI gains gate G5: a static check of where the agent may open network connections and which host names it may name, and a traced run of the real binary against a fake printer and server on Linux. Protocol and capabilities: none. Requires: nothing. Disclosure impact: none.

## v2.0.0 (2026-12-18)

- Removed: the receipt-less legacy `commands` list in config and heartbeat responses is ignored; on-demand commands run only from the durable, acknowledged `command_delivery` inbox, which the server uses once the agent reports `command_delivery_protocol=1` (every agent since that protocol does so in its first heartbeat, before the first sweep) (#631). Protocol and capabilities: none new. Requires: nothing; a server older than receipt-aware command delivery can no longer trigger on-demand sweeps or polls on this agent.
- Internal: a test pins the offline default billing anchor day (28) to the backend's `billing.DefaultBillingDay` (#634). No behaviour change.
- Internal: `TestWireContractMatchesBackend` compares the agent wire types, JSON tags, named bounds and allowlists with `backend/internal/dca`, and agent-ci runs when those backend files change (#633). No behaviour change.
- Internal: the capability-combination test lists accepted and rejected cases explicitly instead of comparing against a copy of the old implementation (#637). No behaviour change.
- Internal: the macOS package postinstall no longer carries its own copy of the `_printerms` account, state migration and `data_dir` helpers. `scripts/render-macos-pkg-scripts.sh` inlines them from `install.sh` when `scripts/build-macos-pkg.sh` builds the package, and the copy-comparison check is gone. The installed layout is unchanged.
- Added: Windows Setup records whether it installed the tray icon and the Start menu status shortcut, and the agent reports that result in every heartbeat, so PrinterMS can ask the user to run Setup again when one of them is missing (#639). Protocol and capabilities: heartbeat health `desktop_integration_protocol` (1 on Windows) with `tray_icon_state` and `status_shortcut_state` (`ok` or `failed`; absent until a Setup with this change has run). Requires: nothing for the heartbeat, because a backend without these fields ignores them; PrinterMS shows the result only once the backend of the same PR and its migration are deployed. Disclosure impact: the heartbeat also says whether the tray icon and status shortcut were installed (`ok` or `failed`, no paths or errors).
- Fixed: Windows decommission no longer reports a clean removal when the tray icon, its sign-in Run value, the Start menu status shortcut or the public status folder could not be removed. The cleanup now fails, keeps the Apps & Features entry so the uninstaller can retry, and logs each leftover. Windows Setup still finishes when the tray icon, its Run value or the status shortcut cannot be set up, but its completion message now says so and asks to run Setup again, which repairs them. An earlier maintenance copy that could not be removed, or a tray icon that `windows_tray: disabled` could not fully remove, is still only logged.
- Changed: reset baselines stored under a differently cased or padded manufacturer are rewritten to the canonical manufacturer-and-serial key once when the agent starts, and lookups are a direct key match. Aliases that disagree are dropped at load with a warning (the lookup already ignored them). Serial-only baselines written by agents up to v0.2.4 are still read as a fallback.
- Changed: a printer that a completed discovery sweep probed but did not find is evicted only when its last-seen time is older than 7 days (`docs/adr/0586-agent-discovery-sweep-and-registry-2.md`). The missed-sweep counter that evicted printers without a last-seen time after 3 sweeps is removed; every registered printer has a last-seen time, so field behaviour is unchanged.
- Internal: `// ADR-NNNN` pointer lines above the code each architecture decision record governs (`docs/adr/0574-adr-pointers.md`). No behaviour change.
- Internal: code comments removed under the no-comments rule (`docs/adr/0001-no-code-comments.md`); the decisions they held are ADRs in `docs/adr/`. No behaviour change.
- Added: hybrid post-quantum signatures for update manifests and model definitions. An agent built with a schema_version 2 trust root (an Ed25519 and an ML-DSA-65 key per id, both must verify) accepts only schema_version 2 envelopes, keeps them in separate `.v2.json` files with the v1 sequence as the rollback floor, and fetches them from `/api/v1/dca/update-manifest-v2`, `/api/v1/dca/model-definitions-v2` and `/api/v1/dca/model-definitions-v2/shadow`. Agents built with today's Ed25519 roots are unchanged; v2.0.0 is built with the final hybrid roots `final-hybrid-c-d-e` and `final-hybrid-a-2027-e` (2-of-3, the old keys A and B are no longer accepted). The root and sign tools accept ML-DSA-65 keys (PKIX/PKCS#8 PEM or raw `nist-pqc` public keys), `-mu-out` for Cloud KMS external-mu signing and `-signature id/alg=path`. Strict JSON now also refuses keys that differ only by case. See `docs/DCA/HYBRID-SIGNATURES.md`.
- Added: `printerms-signing-drill`, a release-machine tool (not in the agent) that rehearses emergency signing with the real keys under its own signature domain, so a drill envelope never verifies as a manifest or a bundle. See the recovery drill in `docs/DCA/dca_key_separation_runbook.md`.
- Fixed: Canon imageRUNNER ADVANCE printers report their black and colour counters. The Canon pack walked a column no Canon answers (`…1602.1.11.1.3.1.3.1.4`), so every Canon sent its total only and a colour Canon was never billed. It now walks the full counter table `…1602.1.11.1.4.1.4` (101 total = 108 black + 122/123 colour on public iR-ADV captures), and the dealer-selected table `…1602.1.11.1.3.1.4` (no 101/108) only when the full one is empty. A full-table split is sent only when it adds up to 101, a Canon without colour pages sends no split (a black-and-white Canon keeps billing its total). The Canon counter rule gains revision 1.
- Fixed: a black-and-white Ricoh without the "Total Prints: B&W" counter (type 609; MP 301/3352/4054/501, IM 430/550/600, SP 325) reports its engine total as black. The fallback print 401 + copy 201 left out fax prints (MP 4054: 14082 pages) and counted 396 pages too many on an SP 325SFNw. A colour Ricoh without 609 sums copy, print and fax black (811+821+830), which equals 609 on all 16 colour walks. The Ricoh model name is read from `…367.3.2.1.1.1.1.0`. The Ricoh counter rule moves to revision 3. A black-and-white Ricoh bills its total, so its series continues; a printer whose billed counters break on the update starts a new, unbilled baseline on the server instead of billing the jump. Requires the backend of #592 and the counter-series restart (migration 20261204100000) deployed first.
- Fixed: Konica Minolta colour counters no longer subtract a page: a cell answering -1 ("not supported", bizhub C200 single-colour print) was summed into colour. A bizhub C200 adds its fax/box print cell (`…18334.1.1.1.5.7.2.3.1.7.1`) to black when the function cells fall short of the machine total by at least that much, so its split adds up and bills. The Konica Minolta counter rule gains revision 1.
- Fixed: Brother scan counts the documented scan places only (ADF, flatbed, ADF duplex). The extra type-4 row is not a machine total on every model (MFC-L2710DW: 2 against 22 + 17), so a scan meter stuck at 2 now grows. The Brother counter rule gains revision 1.
- Fixed: Pantum no longer reports a scan count: the cell read as scan (`…40093.1.1.3.11`) is the drum's page counter, which grows exactly with the total. A Pantum whose engine cell answers 0 reports the life count of its mirror cell.
- Fixed: OKI's private engine counter is read from the row that names itself "Engine" in impressions (`…2001.1.1.1.1.100.1.1.1.3.1`, a DisplayString), not the rated-life column; OKI private toner levels are DisplayStrings with the colour in the sibling column, and stand in only when the standard table has no toner level, so the image drum row stays.
- Fixed: a black-and-white printer whose private black counter disagrees with its impressions total is billed on the total. HP LaserJet Pro M404dw (39478 total, 22592 black, 0 colour) and 4103fdw, and the black-and-white Lexmark MX431 and MS811 on impressions firmware, sent no billable reading because the split had to add up to the total exactly. When the marker tables prove a single black colorant and the colour meter is absent or 0, the total is sent as black; a colour engine, a colour meter above 0 or a missing proof still withholds the split.
- Fixed: the Kyocera model name is read from `kcprtGeneralModelName` (`…1347.43.5.1.1.1.1`) instead of the standard `prtGeneralConfigChanges` counter.
- Removed: macOS 12 Monterey support. The agent and its tools build with Go 1.27.5 (toolchain in `agent/go.mod`), which requires macOS 13 Ventura or newer, so `install.sh`, the agent site's bootstrap, the download page and the macOS package now refuse macOS older than 13 (PMS-S006, PMS-B004). The package's allowed range was macOS 11 and newer and now starts at 13.0. macOS agents are not self-updated (delivery is disabled server-side), so a running macOS 12 agent stays on its current version, and reinstalling it on macOS 12 is refused.
- Changed: a printer that does not answer SNMP stops costing a timeout per request. After a timeout before any answer one `sysUpTime` request confirms the silence and the session's other requests are skipped, so an identity check costs two timeouts (three when it starts with a table walk). The identity check tries first the serial source that last proved the printer.
- Changed: when a printer's IPP port refuses the connection, the status poll does not ask it over IPP again for 6 hours or until its address changes. Counter, toner and identity queries always ask, and timeouts never start the pause. The IPP client stops trying further paths after a connection failure and tries the path that last worked first.
- Changed: the colorant table is read once per toner poll.
- Changed: uploads send the stored telemetry bytes without decoding and re-encoding them, reuse gzip writers, read the outbox in pages of at most 16 MB and acknowledge a page in one transaction. The outbox counts its content once at start instead of on every heartbeat and write. Delta-suppression fingerprints are stored as SHA-256 hashes, so the first upload after the update re-sends unchanged snapshots once.
- Changed: discovery, the heartbeat and local state saves no longer wait for a printer that is being polled; each printer has a network lock and a short state lock.
- Changed: on macOS the update helper refuses an untrusted commit marker at once instead of waiting for the timeout, as on Linux.
- Fixed: the update download judges the manifest's expiry by the agent's update clock.
- Fixed: a colour printer's toner snapshot no longer shrinks to black only when another record in the same batch is invalid.
- Fixed: a device token that exists but cannot be read (permissions, DPAPI or a corrupt file) stops the agent with an error instead of starting a new enrollment or activation.
- Fixed: the root update helper on Linux reads collector files without following symbolic links and with a size limit, and Windows update markers and copied update files get their LocalSystem owner when they are created instead of afterwards by path.
- Fixed: a device the agent cannot describe in its local state no longer makes the billing-window anchor re-run every hour all month.
- Fixed: the pre-sales check reports how many addresses it really probed when it hits its time limit, and still evaluates the printers it found.
- Fixed: alert and console rows are ordered numerically (1.2 before 1.10), so the alert cap keeps the right rows.
- Fixed: Xerox, Ricoh, Lexmark and Sharp counters no longer change between reads of an unchanged table. Where several table rows claimed one counter, the agent took a different one at random. Now the exactly named Xerox or Sharp row counts, a single match or equal rows count as before, and differing rows give no value: an unclear black or colour counter withholds both and is not replaced by the total, an unclear scan counter withholds scan only. A printer whose black or colour counter is withheld shows its counter as having no data instead of readable, unless a certified monochrome total bills. The counter rule of these four vendors gains a selection revision.
- Fixed: a failed or partial counter read no longer bills another meter. A walk that times out or answers empty looked like a printer without a black/colour table, so the standard total, an IPP or vendor total, or another scan table stood in for one cycle and the server billed the difference between the two meters as pages. The agent now remembers per printer and counter rule which meters it has shown (`meter_memory.json` in the data directory, separate from the reset baselines so a downgrade keeps working): a missing black or colour meter, or a certified monochrome total that is missing, withholds the reading and leaves it pending for the status catch-up; a total from another source (standard, vendor or IPP) is left out; a scan value from another source is left out but never withholds the reading. Each vendor pack now names its scan source (HP ADF/flatbed or size tables, Brother place rows or all rows, Sharp send total or per-colour rows, Konica Minolta scans scalar or Scan/Fax cell, Ricoh type codes), and a failed HP size-table or Brother type-column walk gives no scan instead of a partial or doubled sum. A printer read for the first time has no memory yet, and one that loses a meter for good stops billing until it shows it again or its counter rule changes. The counter rule is unchanged.
- Changed: Go dependencies updated: `golang.org/x/net` 0.64.0, `golang.org/x/sys` 0.50.0, `golang.org/x/mod` 0.43.0 (and the indirect `x/crypto`, `x/sync`, `x/text`, `x/tools`). Go 1.27.5 and `x/net` 0.64.0 fix GO-2026-7038, GO-2026-7049, GO-2026-7051 and GO-2026-7052 (CPU and memory use in HTTP/2, IDNA and JSON decoding, and HTTP/2 connection pooling through an HTTPS proxy). No behavior change.
- Removed: dead code (the inactive adaptive throttle, unused IPP and queue functions, test-only helpers); test helpers no longer link the `testing` package into the agent, and the Windows installer's and tray's development UI code is built only with the `setupdev`/`traydev` tags.
- Tooling (not in the shipped agent): update and model-definition signing share one signed-envelope implementation; `printerms-modeldefs-sign -key` now requires `-trust-root` and refuses a key that is not in the root.
- Release check (counter selection and failed reads): cleared 2026-12-11. The owner-approved read-only production audit found no exposed billed machine: no mono, colour, scan or total in `dca_counter_samples` of the Xerox, Ricoh, Lexmark and Sharp devices ever fell, and the 3 Ricoh split flips were one-day failed walks. All 138 stored walks were replayed through the v1.13.0 and the new counter code. The 23 that differ belong to 20 Email-billed devices, so nothing they report is billed. No organisation has the counter source fallback on. The only agent-billed usage fees (12 Ricoh P 800) show no difference, and the colour Canons and Sharps of monitor-only organisations have no agent counter reading yet, so their first split is a start, not a billed jump. No rebaseline is needed. The backend fixes for a missing start counter (#560) and the separate scan anchor (#571) are live since the 2026-11-26 deploy. Re-check before the tag if an Email-billed organisation switches printers to Agent billing (docs/DCA/counter_toner_oid_research.md §12.3).
- Protocol and capabilities: heartbeat health `update_manifest_envelope_protocol` and `model_definition_envelope_protocol` (2 for this release's hybrid roots), sent also as query parameters on `GET /api/v1/dca/config`; the agent fetches `/api/v1/dca/update-manifest-v2`, `/api/v1/dca/model-definitions-v2` and `/api/v1/dca/model-definitions-v2/shadow` instead of the v1 routes.
- Requires: the production backend with the v2 endpoints, #592 and the counter-series restart (migration 20261204100000), v2 envelopes published and `DCA_HYBRID_ENVELOPES=on`, then the repository trust-root variables set to the hybrid roots before the tag (docs/DCA/HYBRID-SIGNATURES.md, "Go-live order"). Release candidate first (installers and self-update changed).

Disclosure impact: the customer security notice's A4 row (signing keys) must change before the tag. Updates and model definitions are signed with hybrid Ed25519 + ML-DSA-65 keys, 2 of 3; the old keys A and B are no longer accepted, so the transition caveat goes; recovery key E is kept for emergencies, its Ed25519 half in a separate Google Cloud project and its ML-DSA-65 half in AWS KMS (no customer data). macOS 12 is no longer supported. No new collected data, destination, protocol or port: discovery probes in the documented order, the silence check reads the standard uptime value, and the v2 routes are on the same host. The Windows tray icon and status shortcut result in the heartbeat (#639, `ok` or `failed`) is installation status under the notice's existing "Agent version and update status" data row, so it needs no notice change.

## v1.13.0 (2026-11-16)

- Fixed: Pantum printers report their real page counter. Their firmware answers the standard marker life count with a constant 0 (unit impressions) while the private engine counter `40093.1.1.3.12` and its mirror `40093.6.4.1` carry the life count (field device walks of an M7100DW, M7310DW and BM5100ADW on 2026-11-13: 71058, 4313 and 49028 against 0), and the agent kept the standard 0. A vendor pack that reads the private copy of the marker life count (`VendorCounters.TotalIsMarkerLife`, Pantum only) now replaces a zero standard total with its positive total and keeps the live standard unit; when the private read fails in a cycle, no total is uploaded rather than the standard 0, so the series never drops back to zero. The total stays split-free, so the server bills it as B&W from the black-only toner set; the counter rule is unchanged.
- Added: the Pantum pack reads `40093.1.1.3.11` as the lifetime scan counter. It is the only private Pantum counter that exceeds the life count (M7310DW: 5003 against 4313), so it cannot be a print or copy subset; not yet confirmed against a printer's information page.
- Fixed: the Windows Setup window no longer fails with Edge's "cannot read and write to its data directory" on some computers. Since 1.12.0 the WebView2 profile was one shared `ProgramData\PrinterMS\Installer\WebView2` folder that only SYSTEM and Administrators could open, which locks out WebView2's helper processes. Each Setup run now gets a new, randomly named profile inside that administrator-only folder, open to SYSTEM, Administrators and the account Setup runs as, and deletes it when the window closes; the old shared profile is removed. The same window is used by the maintenance program, which failed the same way.
- Fixed: when the modern Setup window has not loaded 45 seconds after it opened (WebView2 failed without reporting an error), Setup switches to the native Windows interface instead of leaving a blank window.
- Fixed: closing the PowerShell window of the download page command while it shows the activation code no longer leaves Setup running invisibly for up to seven days. A quiet Setup whose output goes to a pipe stops waiting for approval when the process that started it exits and nothing reads the pipe any more; running the command again resumes the same activation request, so every new attempt no longer fails with `PMS-I007` and exit code 1. The `PMS-I007` message now says how to end a Setup left running by an earlier version.
- Changed: the native Setup window (shown when WebView2 cannot start) uses the modern window's title and short ready text instead of its own long introduction; the sidebar caption is no longer in capitals, the "native installer, outbound HTTPS only" footer is gone, and a production Setup shows no trust banner (development and staging builds keep their warning).
- Fixed: the tray icon starts right after an install from the download page PowerShell command. A quiet Setup now starts it when it runs for a signed-in user; a deployment as SYSTEM or in session 0 still leaves it to the next sign-in.
- Protocol and capabilities: none (the existing `scan` field of counter readings).
- Requires: nothing.

Disclosure impact: none. Scan counters are already listed as collected data in the security notice; the Pantum pack reads them from one more private OID.

## v1.12.0 (2026-11-11)

- Fixed: a support walk of a printer that does not answer (asleep or switched off) or is printing no longer closes the request as "identity mismatch" or "busy". The request stays open and the server offers it again after 30 minutes (at most six times). The 2026-11-08 to 2026-11-11 field requests that failed this way all timed out on the identity check; none was a real serial mismatch.
- Fixed: Samsung-engine monochrome printers (Samsung M267x/287x, HP Laser MFP 131-138, Xerox B215) report their toner level again. They answer one spot colorant beside a single black colorant, and the agent took that as proof of a color engine and rejected the black toner row. The marker columns and the colorant table must now agree before either certifies the color capability; the same check lets an HP DesignJet T830 report its four inks.
- Changed: a monochrome engine whose private B&W counter is read (Ricoh and Brother mono printers, whose standard total is in sheets) reports its counter capability as available instead of partial, when the live marker and colorant tables prove a single black colorant. The counter values are unchanged; the support-request offer no longer appears for these printers.
- Fixed: a support walk keeps the printer's own model text: "HP Laser MFP 131 133 135-138" was redacted as a phone number.
- Protocol and capabilities (walk fixes): none. Requires: nothing. Disclosure impact: none.
- Fixed: the agent and its tools build with Go 1.26.11 (toolchain in `agent/go.mod`), which fixes the `net/http` MaxBytesReader header race of GO-2026-6859; Go 1.26.10 failed the agent-ci vulnerability scan.
- Added: printers that answer over SNMP but report no stable serial are no longer dropped silently. The agent keeps them apart as unidentified (never polled, no reading is attributed to them), reports them in the heartbeat, and on a support request walks one by the address it reported, only while the printer there still reports the same sysObjectID and no serial. The walk reads the same compiled roots with the same redaction as any device walk.
- Protocol and capabilities (unidentified printers): heartbeat `health.unidentified_printer_protocol` (1) and `health.unidentified_printers` (at most 64 entries of `ip`, `manufacturer`, `model`, `firmware`, `sys_object_id`, `last_seen_at`; IPv4 only); `device_walks` entries may carry `host` and `sys_object_id` with an empty `serial`.
- Requires (unidentified printers): backend with migration `20261111130000_dca_unidentified_printers.sql` deployed first (an older backend ignores the new heartbeat fields).
- Disclosure impact (unidentified printers): the heartbeat now sends the IP address, make, model, firmware and sysObjectID of printers the agent could not identify; the support walk of such a printer cannot mask its serial in advance. The security notice must mention both.
- Fixed: Pantum printers are discovered again. Pantum leaves the standard serial number empty, so the agent skipped every Pantum as "no stable serial"; it now reads the serial from Pantum's own SNMP branch (`40093.1.1.1.5`, then `.6.1.2`, then `.10.1.1.4`) at discovery and when it re-checks identity before each reading.
- CI only: the scope-lock tests wait for the background device prime before their temporary data directory is removed, which made `TestDeviceWalkConcurrentWithScopeChangeAndMergeCompletes` fail on Linux runners. The agent is unchanged.
- Added (tooling, not in the shipped agent): `printerms-agent-docgen` writes the settings snapshot of the public docs site from the configuration structs. It is a repository tool and is not released with the agent.
- Fixed: one device that reports a control character (for example a tab) or an oversized model, manufacturer, firmware or hostname no longer makes the whole telemetry batch fail validation, which used to drop the counters of every printer in that batch every cycle. Identity text is cleaned and cut to the wire limits where the device reference is built, and any record that still fails is dropped on its own instead of the batch (`proto.SanitizeDeviceRef`, `TelemetryBatch.WithoutInvalidRecords`, with a fuzz test).
- Fixed (security): the Windows Setup and tray restrict DLL loading to System32 before any GUI package initialises (`internal/dllsearch`), and Wails uses `DLLSearchSystem32`, so a DLL planted next to a downloaded Setup no longer runs elevated. Setup pins the WebView2 environment overrides and keeps the WebView2 profile in the protected `ProgramData\PrinterMS\Installer\WebView2` folder.
- Fixed (security): the macOS package now installs the same layout as `install.sh`: the collector runs as `_printerms` (it ran as root after a .pkg install), the old root layout is migrated, and the decommission helper is installed. Both the package and `install.sh` refuse to install when the binary's directory (`/usr/local/bin`) is writable by a non-root account, such as Homebrew on an Intel Mac (`scripts/test-macos-pkg-scripts.sh` checks the two stay identical).
- Fixed (security): the Linux update helper copies the candidate into the root-only `/var/lib/printerms-agent-update` once, verifies that copy and installs only from it, so the collector account can no longer swap the file between check and install. The Windows helper refuses an `AgentUpdate` or `PrinterMS` folder whose owner is not SYSTEM or Administrators.
- Fixed (security): the Linux package keeps its upgrade restart marker in the root-only `/var/lib/printerms-agent-update` instead of the collector-owned state directory, where root followed a planted symlink. Upgrades from the previous release still restart the service.
- Fixed (security): an SNMP walk keeps at most 2 MiB and each value at most 4 KiB, and values are copied out of the packet buffer, so a hostile device can no longer pin hundreds of megabytes per walk.
- Changed (security): when SNMPv3 credentials are configured and `snmp.min_version` is not set, the agent no longer falls back to v2c or v1 communities. Printers that only speak v2c or v1 next to v3 credentials need `"min_version": "v2c"` (or `"v1"`) in agent.json.
- Changed (security): model-definition trust roots require a threshold of at least 2, and both model-definition and update trust roots refuse a public key listed under two key IDs.
- Changed: the Docker base image is pinned by digest. Release builds verify Go modules and no longer restore the shared Go cache.
- Changed: the cloud scan list may make the agent sweep at most 65,536 addresses in total (one /16), whatever `remote_config.scan_ranges` says; entries past the budget are skipped and reported with the refused ranges. Before, 64 entries of a /16 each (about 4M addresses) were accepted. Under `open` the agent also logs, once per change, the cloud ranges outside the computer's own networks.
- Fixed: after an install link install the macOS and Linux installer no longer ends with "you can close this terminal: the agent keeps waiting and requests a new code" once the agent has already connected; the line only appears while the agent still waits for an activation code (`scripts/test-install-activation-message.sh`). Message wording and catalogs are unchanged.
- CI only: `scripts/test-release-gates.sh` no longer fails when `systemd-analyze verify` reports deprecation warnings about the runner's own units (`CPUAccounting= has been removed` on the newer Ubuntu image, which broke every agent-ci build since 2026-11-01). Messages about the agent's units in `packaging/` still fail the gate. The shipped binaries and units are unchanged.
- Changed: the `check` report is built without `html/template`, whose reflection kept unused code in every binary: windows/amd64 13.29 → 11.12 MB, linux/amd64 11.80 → 10.53 MB, darwin/arm64 12.06 → 9.95 MB. The report looks the same and still escapes every printer and operator value.
- Changed: the cloud transport keeps a TLS session cache, so the heartbeat (which outlives the idle connection) resumes the session instead of a full handshake with the certificate chain. SPKI pinning still runs on resumed connections.
- Changed: the upload loop no longer reads the outbox every 5 seconds. It drains at start, on every enqueue and after a full page at once, with a 10-minute safety drain; back-off on failures is unchanged.
- CI only: `TestUploadLoopIsWokenByEnqueue` waits for the local ACK after the server counted the upload, which raced on a loaded runner. The agent is unchanged.
- Protocol and capabilities: heartbeat `health.unidentified_printer_protocol` (1) and `health.unidentified_printers` (see above); nothing else.
- Requires: backend with migration `20261111130000_dca_unidentified_printers.sql` (deployed to production 2026-11-11 before the tag).

Disclosure impact: the unidentified printer heartbeat fields and their support walk are covered by security notice 1.23 (#511). The next notice revision adds the 65,536-address cap on the cloud scan list, the local log of cloud ranges outside the computer's own networks, and that configured SNMPv3 credentials no longer fall back to v2c or v1 unless `snmp.min_version` allows it.

## v1.11.2 (2026-10-25)

- Fixed: on macOS `install.sh` handed an install link token to the collector in a root-owned `0600` file, which the collector (the `_printerms` account since #434) cannot read, so every macOS install link install fell back to the activation code with PMS-S019 and the link stayed unused. The token file now belongs to the collector's account on macOS as it does on Linux, and `scripts/test-install-token-handover.sh` pins the owner, mode and content for both platforms. Windows is not affected.
- Protocol and capabilities: none.
- Requires: nothing. The change is in `install.sh` only, so the agent binary behaves as v1.11.1 and a running macOS agent is not updated (macOS is not self-updated): re-run the install link command or `install.sh` after the production Worker serves v1.11.2.
- Release process: released without a `-rc` candidate by the owner's decision of 2026-10-25 (AGENT-VERSIONING.md §4 asks for one for installer changes); the change is one `chown` line pinned by `scripts/test-install-token-handover.sh`.

Disclosure impact: none.

## v1.11.1 (2026-10-25)

- Fixed (release pipeline, no agent binary change): the versioning check read the changelog section through pipes into `awk` and `grep -q`, which stop reading early; under `pipefail` the writer's SIGPIPE failed the valid agent-v1.11.0 check on its long section, so v1.11.0 was never published. v1.11.1 ships the same agent code as v1.11.0 with the fixed check, which now also counts as a pipeline change.
- Protocol and capabilities: none beyond v1.11.0.
- Requires: nothing beyond v1.11.0.

Disclosure impact: none beyond v1.11.0 (security notice 1.21 adds install links and the Start menu status shortcut).

## v1.11.0 (2026-10-25, tagged, never published)

- Release summary: install links and campaigns (#438), Windows tray and public status file (#439), app-decided update policy, tray update approval and the Setup redesign (#447, #448), scan-scope, update-chain and token hardening with the 24 hour soak (#434), separated update and model-definition signing roots (#437), walk findings (#427), OS minimum gate (#424). Each entry below names its own protocol fields.
- Requires: production backend at main 1e60ff8f (migrations through 20261025120000), deployed 2026-10-25 before this tag.

Disclosure impact: customer security notice 1.20 (HU/EN, PDFs) and the IT one-pager describe the tray icon and status file, the app-decided update policy with the 24 hour soak and local approval, the scan-scope rules and heartbeat posture fields, the DPAPI device token and the macOS `_printerms` account. Install links and the Start menu status shortcut are added in notice 1.21, published right after this tag (owner decision 2026-10-25 not to hold the release for it).

- Fixed: the Windows-only fresh installation test expects the new `updates.mode: automatic` default (it still expected approval and failed the Windows native smoke after #447).
- Changed: the agent update policy is decided in PrinterMS. The Windows Setup window (web and native fallback) no longer offers an update mode, and a new installation writes `updates.mode: automatic`, which follows the organization's or network's policy (the agent applies the stricter of the two): automatic installs a verified update after the 24 hour soak, managed only after a member requests it. IT restricts a computer locally with `--update-mode approval|managed` (managed is newly accepted by Setup); `install.sh` and `install.ps1` take the same values in `DCA_UPDATE_MODE` and default to automatic. Upgrades keep the existing mode (no released agent wrote the approval default). Disclosure impact: new installations update on their own when PrinterMS is set to automatic (the default); the customer notices are updated.
- Added: in local approval mode an administrator can approve the waiting release from the Windows tray icon ("Install update now", confirmation, UAC). The elevated tray writes `update-approval-request.json` (version and time, valid 24 hours) into the collector's state directory and asks for a heartbeat; the collector forwards it with its own token to `POST /api/v1/dca/update-approval`, bound to the waiting assignment, and the server sets the same manual request a member's request in the app sets, refuses a suspended network and logs `node.update_approved_locally`. The 24 hour soak still applies. The collector advertises the option with `update_approval` in the public status file, so an older collector is never offered one. Disclosure impact: who can start an update in approval mode (the computer's administrator); the customer notices are updated.
- Changed: the tray icon describes the local update mode as following PrinterMS (automatic) or as a local restriction (approval, managed). In managed mode its menu also shows a release that arrived for IT to install.
- Changed: the Windows Setup window has a brand-blue navigation pane, Windows 11 type and controls, its own icon in the title bar and a title bar in the window colour; the activation screen shows only the code, and the finished screen only its title and that the window can be closed. A computer older than Windows 10 (PMS-I003) or an incomplete package is told so when the window opens, instead of after Start.
- Added: `scripts/win-vm.sh` develops the Windows Setup and tray from a Mac against a Windows VM (build, copy, launch, screenshots, live-reload Setup UI). The live UI loader exists only in `setupdev` development builds; release builds are unchanged and the release workflow rejects a Setup that contains it (docs/DCA/WINDOWS-VM-DEV.md).
- Added: install links (docs/DCA/remote_install_campaign_plan.md). The Windows Setup reads the install link token from its own file name (`PrinterMS-Agent-Setup-<TOKEN>.exe`, tolerating browser rename suffixes) or `--install-token`, joins without an activation code, shows who requested the install, finishes as soon as the agent is connected (printer discovery continues in the service) and reports only a failed install's PMS support code. Linux and macOS take `DCA_INSTALL_TOKEN` (install.sh writes a private data-dir `install-token` file that the agent deletes once used or refused). A refused, expired or used-up link falls back to the activation code. The token is never logged in full.
- Added: after a link install the Windows Setup adds a read-only "PrinterMS Ügynök állapota" Start menu shortcut (`agent.printerms.com/allapot#KEY`, the key derived one-way from the device token) once the server confirms that key (also when a plain Setup resumes a link approval, and an upgrade retries a lookup that failed when the shortcut is missing); a code-approved identity gets no shortcut; uninstall removes it right after the server confirms revocation.
- Changed: an install link provided while an earlier activation code is still pending replaces that code at once; a request an install link already approved is resumed after a restart instead of joining again.
- Added: `install.sh` reports a failed install link install: every step after the token is known has a fixed `PMS-S001`…`PMS-S020` support code (catalog `agent/installer-failure-codes.json`, docs/DCA/install-failure-codes.md). The token is normalized and `DCA_SERVER_URL` validated before any download; on a non-zero exit the installer prints the code in the selected language and sends only the code (best effort, at most 5 seconds, token on curl's stdin, never in argv or logs). When the installed agent has not joined with the link within the 90-second activation wait it prints and sends `PMS-S019` and still exits 0. `install.sh` also checks for sha256sum/shasum before downloading.
- Added: `install.sh` reads the install link token from `DCA_INSTALL_TOKEN_FILE` (first line of a regular file, deleted at start) so the agent site's bootstrap no longer puts the token on the `sudo env` command line; `DCA_INSTALL_TOKEN` keeps working.
- Added: macOS installer package (`PrinterMS-Agent.pkg`, `scripts/build-macos-pkg.sh`) that installs the agent like install.sh and reads an install link token from its file name; the release job is gated on `AGENT_MACOS_PKG` and Developer ID/notarytool secrets.
- Protocol and capabilities: `install_token` on device-authorization requests and `auto_approved` on the response; the agent reads the public install link view (`GET /api/v1/public/dca/install-link`) and posts `/api/v1/public/dca/install-link/setup-failure` with the token as Bearer (Windows Setup and now also `install.sh`, body `{"code":"PMS-X000"}`); after an install Setup calls `GET /api/v1/public/dca/node-status` with the derived status key as Bearer to decide on the Start menu shortcut. No new heartbeat capability.
- Requires: a backend with migration 20261024120000 (install links) before agents send `install_token`; older backends ignore the field and the agent shows the activation code as before.
- Changed: the release embeds the transition update trust root (`release-a-2026`, `release-b-2026`, `release-c-2026`, `release-d-2026`, threshold 2) and the separated model-definition root (`modeldefs-a-2026`, `modeldefs-signing-2027`, threshold 2), set through `DCA_AGENT_UPDATE_TRUST_ROOT` and `DCA_MODEL_DEFINITION_TRUST_ROOT` from `infra/*/fleet-trust-roots.txt`. No agent code change; new trust roots make this release a MINOR version. Requires: the repository variables set before the rc tag (dca_key_separation_runbook.md step 6).

Disclosure impact: the security notice must describe install links and the Start menu status shortcut (a key derived from the device token, read-only status): a link token in the installer file name or `DCA_INSTALL_TOKEN` joins the agent to the issuing service company's network without a code; Setup reads the link's public view (service company, client, printer count); Setup, `install.sh` and the agent site's Linux/macOS bootstrap send only a failed install's support code (for install.sh also when the agent has not joined within the wait), with the token as Bearer and no other payload.

Disclosure impact: none until the final C+D update root ships; the A4 residual-risk sentence stays true until then (SECURITY-NOTICE-MAINTENANCE.md row A4).

- Fixed: a document scanner without a print meter (HP 9250C Digital Sender, Brother ADS-2400N) uploads its lifetime scan count; the counter reading was dropped because it had no total and no mono/color split (device walks 2026-10-05 and 2026-10-12).
- Added: Epson mono/color split from the private print-page cells `1248.1.2.2.27.1.1.{3,4}`, reported only when B&W + color equals the standard impressions total of the same read (EcoTank L3270 device walks 2026-10-05 and 2026-10-12). The builtin counter rule is unchanged, so no device is put on hold.
- Fixed: an `hrPrinterDetectedErrorState` sent as hex text ("00 00", Honeywell PX4ie) is decoded as text instead of raising false low/no toner, missing supply and output near full errors; Honeywell and Intermec label printers are recognized from sysDescr.
- Changed: device walk profile 4 keeps the HP scanned-media PML REAL values as hex instead of a digest or codepage-decoded noise.
- Protocol and capabilities: `walk_profile_version` 4; strategy `builtin:epson` joins the model-definition counter strategies. No new wire fields.
- Requires: the backend walk allowlist from the same PR deployed before this agent is released (an older backend rejects a profile 4 walk of an HP scanner).

Disclosure impact: none (the walk keeps only additional numeric scan meter values).

- Fixed: `install.sh` refuses macOS older than 12 and `install.ps1` refuses Windows older than 10 (7, 8, 8.1, Server 2008 R2/2012) with a localized message before downloading or changing anything, instead of installing a launchd daemon that dyld aborts at every start (`Symbol not found: _SecTrustCopyCertificateChain` on Big Sur). Uninstall stays available.

- Added: one shared scan-range rule in `internal/config/scan_ranges.go`. The local rule (`DCA_CIDRS`, Setup `--ranges`, and `agent.json` `cidrs` when the sweep is planned) still accepts public space, and now also refuses link-local 169.254.0.0/16 and cloud metadata hosts (169.254.169.254, 100.100.100.200, fd00:ec2::254, or a range containing one) next to loopback, multicast, 0.0.0.0/8 and broadcast, with a specific English and Hungarian Setup message per kind. `DCA_CIDRS` with such an entry now fails config load. The cloud rule (`CloudScanRange`) mirrors the backend: RFC 1918, CGNAT 100.64.0.0/10 and ULA fc00::/7, at most IPv4 /16 or IPv6 /112; it is applied to cloud-supplied lists (see below).
- Changed: the discovery host plan never probes a loopback, link-local, multicast, unspecified, broadcast or cloud metadata host, bare addresses and interface-derived ranges included, whatever the scope source. Public ranges are still planned. IPv6 DNS-SD scopes broader than /112 stay unplanned and are not logged as rejected.
- Changed: activation `requested_cidrs` and heartbeat `local_cidrs` leave out public `agent.json` entries, because the cloud may not set them (the network page's "adopt local ranges" action would fail). They are still swept from `agent.json`.
- Added: local `remote_config.scan_ranges` (`open` by default, `bounded`, `locked`; `DCA_REMOTE_SCAN_RANGES` overrides it) is parsed and validated, and an unknown value fails config load.
- Changed: every printer contact (counter, supply and status polls, prime and anchor reads, discovery probes and the on-request device walk) passes one scope check, which reads a lock-free snapshot of the effective scan scope and the always-denied host classes. A printer already in the registry (restored from disk or found under an earlier scope) whose address lies outside the scope receives no SNMP or IPP request, and a scope change stops work in flight at once. WS-Discovery and DNS-SD answers outside the scope are discarded, restored known-printer hints must pass the same check, and a device walk for a printer outside the scope reports `rejected_scope` instead of `not_owner`. The local IPP-over-USB connector stays exempt. The interface-derived fallback scope is renewed at the start of each discovery sweep.
- Changed: cloud-supplied scan lists pass the cloud scan-range rule. Public, loopback, link-local, cloud metadata, multicast, unspecified, broadcast and too-broad entries (wider than IPv4 /16 or IPv6 /112) are dropped and reported in the heartbeat. When the rule and the local cap leave nothing of a list with a parseable entry, the agent switches to an explicit empty cloud list and sweeps its local allowance (`agent.json` cidrs, else its interface ranges) instead of keeping the previous cloud list. A list of nothing but unparseable entries still keeps the last known good list.
- Added: `remote_config.scan_ranges` caps the cloud list. `open` uses every entry that passes the cloud rule, `bounded` only entries inside a local `agent.json` cidrs prefix or equal to a local exact address (the interface ranges when cidrs is empty), and `locked` none. Entries the policy declines are reported next to the rule's rejections. Under `bounded` and `locked` a cloud `ws_discovery_enabled` or `ipp_usb_enabled` of true is ignored (the local setting decides) and only false applies. On a work-assignment network the server work scope keeps the cloud list before the cap, so a printer is polled only when both scopes cover it.
- Changed: a scope change, including the first cloud list after start, removes registered printers outside the new effective scope from the registry and reports the count. The known-printer file is rewritten without them unless the registry is left empty, in which case restore filters the old hints by scope again. The IPP-over-USB connector is exempt.
- Changed: the interface-derived IPv6 /64 prefixes in the fallback scope only filter DNS-SD answers and are never swept. While that fallback is in use, answers from the host's own IPv6 subnets are kept. Link-local answers are always discarded.
- Protocol and capabilities: device walk failure reason `rejected_scope`. Heartbeat health carries the security posture: `security_protocol` 1, `scan_range_policy`, `rejected_cidrs` (at most 64 canonical entries of at most 64 bytes, omitted when empty), `rejected_cidrs_unparsed`, `out_of_scope_devices` and `update_mode`. The web app gates the cap label and the refused-range notice on their presence. Older backends ignore the new health fields.
- Requires: the group's backend scan rule and migration A (posture storage, walk reason `rejected_scope`) deployed before the agent release.

Disclosure impact: the scan-scope chapter (04) and threat rows B1/B2 must describe the local and cloud scan-range rules, the `remote_config.scan_ranges` modes (the cloud cannot widen a bounded or locked host's scope, nor switch WS-Discovery or IPP-over-USB on there), the polling choke point (no printer outside the effective scope is contacted, known printers included) and the new heartbeat posture fields (policy, refused cloud ranges, out-of-scope printer count, update mode), updated with the group's notice sources.

- Added: `snmp.min_version` (`v1` default, `v2c`, `v3`) is the lowest SNMP version the agent tries. `v1` keeps the v3 → v2c → v1 order, `v2c` tries v3 (when configured) and then v2c, and `v3` tries only v3, so no community string is sent. The discovery prober, `--check` and `--walk-device` apply it, and a remembered printer whose stored v1 or v2c route is below the minimum is not polled over it (an SNMP-identity printer is dropped and rediscovered). An unknown value fails config load.
- Changed: `public` is the implicit community only while `snmp.min_version` permits v1 or v2c. With `v3` no community is injected, and without an `snmp.v3` username the agent logs an error at start, discovers and restores no printer and keeps sending heartbeats.
- Changed: SNMPv3 credentials with MD5 authentication or DES privacy fail config load with `snmp.v3: MD5/DES requires allow_weak_v3_crypto` unless the new `snmp.allow_weak_v3_crypto` (default false) is true. An installation that uses MD5 or DES today must set the flag (or move to SHA-2 and AES) before it takes this release.
- Protocol and capabilities: heartbeat health `snmp_min_version` (v1, v2c or v3) and `snmp_weak_v3_crypto` (sent as false too). The backend posture storage of the scan-scope group already accepts both; older backends ignore them.
- Requires: nothing beyond the scan-scope group's backend posture storage.

Disclosure impact: the SNMP chapter (04) and the customer IT one-pager must describe `snmp.min_version` (v3 sends no community), that `public` is used only while v1 or v2c is permitted, the MD5/DES opt-in and the two new heartbeat posture fields, updated with the group's notice sources.

- Changed: agent and Windows Setup log records show the activation code masked as `AB**-****`, the first two characters and a fixed mask. The console banner, `--activation-code`, the local activation status file and the Windows Setup window keep the full code, because the operator reads it there.
- Changed: device walk profile 5 drops `prtGeneralPrinterName` (`1.3.6.1.2.1.43.5.1.1.16`, the owner-assigned printer name) and, inside the manufacturer private branches, replaces text longer than 16 bytes with `<redacted text len=N>` unless it is a number, a dotted version (`V1.02.00.20141201`) or hex digits. Serial fields and the packed values kept as hex are exempt, and a value the rule keeps still passes the address, serial and contact rules. Vendor counter and panel labels longer than 16 bytes (for example the HP model-name field or a Ricoh counter name) now reach reviewers as their length only; numeric meter values are unchanged.
- Protocol and capabilities: walk `stats.profile_version` 5. No new wire fields or heartbeat capabilities.
- Requires: nothing. The backend walk validator already accepts the `<redacted text len=N>` placeholder; its own dropped list is unchanged, so a walk from an older agent that still carries the printer name is accepted as before.

Disclosure impact: the device walk description (chapters 01 and 08) and threat rows E4 (activation code in logs) and F6 (device walk free text) must state the masked log code, the dropped printer name and the vendor free-text rule, updated with the group's notice sources (row F1 covers the SNMP version floor of the entry above).

- Changed (release pipeline, no agent binary change): a production Worker deploy dispatched with a stable tag must come from that tag's `agent-release.yml` run (`source_run_id` `<run>-production` on a main commit, `verify-final-signed-windows-setup` and `approve-production-installer-promotion` green, `dispatch-production-installer-pins` running or succeeded), and a dispatch without a tag may not carry release-derived pins. Production Windows bootstrap trust is fixed to Authenticode with the PrinterMS signer identity in the deploy workflow and in the Worker. `scripts/test-release-gates.sh` checks the dispatched inputs, both deploy steps, the shared signer constant and the verifier. The next stable release exercises the verifier end to end; a failure stops before the production mutation.
- Protocol and capabilities: none.
- Requires: nothing for the agent. The Worker change and the deploy workflow change ship together.

Disclosure impact: threat row A6 and the customer IT one-pager describe the fixed Windows signer identity, the release-run check of production pins and the out-of-band `cosign verify-blob` of `checksums.txt`.

- Changed: an agent update trust root must require at least 2 valid signatures (`agentupdate.MinTrustRootThreshold`). `ParseTrustRoot`, `EncodeTrustRoot`, `NewTrustRoot`, `Sign`, `Assemble`, `Verify` and `ValidateManifest` refuse a lower threshold, and a hand-built root whose threshold is below 2 or above its key count, so one key can never authorize executable code. An agent built with a threshold-1 root starts with signed updates disabled, and the privileged update helpers that parse the embedded root refuse it too. `printerms-update-root` refuses `-threshold` below 2, and its `-verify` mode, which `agent-release.yml` runs on `DCA_AGENT_UPDATE_TRUST_ROOT` before any build, fails a threshold-1 root. `scripts/test-release-gates.sh` checks thresholds 0, 1 and 2 and fails when a test script builds a threshold-1 root. Model definition roots are unchanged.
- Protocol and capabilities: none.
- Requires: `DCA_AGENT_UPDATE_TRUST_ROOT` at threshold 2 or more before the release. Checked read-only on 2026-10-21: threshold 2 with keys `release-a-2026` and `release-b-2026` and no environment override, so the release does not wait for the key separation runbook.

Disclosure impact: threat row A4 and the update chain description must state that the agent, the root tool and the release gate refuse an update trust root below 2 signatures, updated with the group's notice sources.

- Fixed: the agent and its tools build with Go 1.26.10 (toolchain in `agent/go.mod`), which distrusts the compromised intermediate certificates of GO-2026-6809 in `crypto/x509`; Go 1.26.9 failed the agent-ci vulnerability scan.
- Protocol and capabilities: none.
- Requires: nothing.

Disclosure impact: none.

- Added: a 24 hour security soak before a signed agent update is downloaded or installed. The agent records when it first verified each update envelope in `agent-update-firstseen.json` next to the update manifest (at most 8 entries, the oldest evicted) and waits until the later of the signed `issued_at` and that first verification, plus 24 hours, so a backdated `issued_at` cannot shorten the wait and a restart does not restart it. An unreadable record is logged and reset, which restarts the wait from now; a record that cannot be saved still holds for the running process. First-seen is recorded only after the manifest verifies, also on a replay of an already stored manifest. The wait applies only to a release newer than the running binary and is enforced by the collector before download; the privileged update helpers are unchanged, and a container runtime, which downloads nothing, still reports `update_required` at once.
- Changed: while it waits the agent reports update state `soak_waiting` with the soak end. The state lives only in memory, so `agent-update-status.json` and `agent-update-manifest.json` keep their schemas and values and an older binary rolled back to still reads them.
- Protocol and capabilities: heartbeat `health.update.state` `soak_waiting` with `health.update.not_before` (RFC3339, only with `soak_waiting`).
- Requires: the backend soak state (migration widening `reported_state` with `soak_waiting` and adding `reported_not_before`, and the matching heartbeat validation) deployed before this agent is released; an older backend rejects a `soak_waiting` heartbeat.

Disclosure impact: the update chain description and threat row A1 must state the 24 hour soak from the later of the signed issue time and the first verification on the machine, and the `soak_waiting` state shown in the web app, updated with the group's notice sources.

- Added: update mode `approval` (`updates.mode` or `DCA_UPDATE_MODE`). The agent fetches and verifies an assigned signed update and records its first verification, but downloads and installs it only when the assignment carries `manual_request`, which the server sets when a member of the organization requests the update in the app. The 24 hour soak still applies and runs during the wait, so a request made 24 hours after the first verification installs at once. `automatic` (install once the soak ends, no request needed) and `managed` (never replace the executable) are unchanged, and a container runtime is still always managed. The server only delivers an assignment its own organization or network mode allows, so the stricter of the local and the cloud mode is effective.
- Changed: approval is the default update mode. An empty or missing `updates.mode` now means approval instead of automatic: existing installations whose `agent.json` has no explicit mode (configs written by `install.sh` and `install.ps1` before this release) move to approval with this release and wait for a request in the app; set `"updates": { "mode": "automatic" }` there to keep installing updates without one. A fresh native Windows Setup writes `"approval"` explicitly unless automatic is chosen, a Windows Setup upgrade keeps the existing mode (earlier Setups wrote `"automatic"`, so those nodes stay automatic; a missing or invalid mode becomes approval), and `agent.example.json` shows approval.
- Added: an install-time update mode choice of `approval` (the default) or `automatic`. `install.sh` reads `DCA_UPDATE_MODE`, the legacy `install.ps1` reads `$env:DCA_UPDATE_MODE`, and Windows Setup takes `--update-mode approval|automatic` (also `--update-mode=`, with `--quiet` too) and offers the choice in the window of a new installation (two options in the web window, an "only after approval" check box in the native fallback window), preset to approval or the `--update-mode` value. Letter case and surrounding spaces are ignored; any other value, `managed` included, stops the installer before anything changes. Every new `agent.json` names its mode explicitly, approval when nothing was chosen. A Windows Setup upgrade keeps the existing mode unless `--update-mode` is given, which replaces it; re-running `install.sh` keeps an existing config and its mode and logs that `updates.mode` in `agent.json` is where to change it. The short install commands take the choice as `?update-mode=automatic`, which the download page offers for a release from 1.11.0 on and the Worker passes to `install.sh` as `DCA_UPDATE_MODE` and to Setup as `--update-mode=` (refused for an older release); without it they install with approval.
- Changed: while it waits for a request the agent reports update state `blocked_by_policy` with failure detail `approval_required` and no failure code. The wait lives only in memory like `soak_waiting`, is not a failure (no retry delay) and is reported once, so `agent-update-status.json` keeps its schema and values and an older binary rolled back to still reads it. A tampered or unverifiable manifest still fails before the approval check.
- Protocol and capabilities: config `update.manual_request` (read); heartbeat `health.update.state` `blocked_by_policy` with `health.update.failure_detail` `approval_required` (the only detail sent without a failure code) and `health.update_mode` `approval`.
- Requires: the backend that delivers `manual_request` and accepts `approval_required` on `blocked_by_policy` (the soak and approval backend change of this group) deployed before this agent is released; an older backend rejects the approval wait heartbeat.

Disclosure impact: the update chain description, threat row A1 (default update mode) and the customer IT one-pager must state that approval is the default update mode (a signed update installs only after a member requests it in the app, never before the 24 hour soak), that the stricter of the local and the organization or network mode applies, that a Windows Setup upgrade keeps the existing mode while installations without an explicit mode switch to approval, the install-time choice of approval or automatic in every installer (the Setup window, Setup `--update-mode`, `DCA_UPDATE_MODE` for `install.sh` and `install.ps1`), and the "waiting for approval" state shown in the web app, updated with the group's notice sources.

- Changed: the `server_url` host, from `agent.json` or `DCA_SERVER_URL`, must be `printerms.com` or a name under it, so an edited config cannot send the device token to another host. Loopback hosts (`127.0.0.0/8`, `::1`, `localhost`) still pass over https and, as before, over http for local development. A self-hosted or test server needs the new local `allow_custom_server_url: true` or `DCA_ALLOW_CUSTOM_SERVER_URL=1` (only the value 1, and it can only turn the override on); without it config load fails with `server_url host must be printerms.com or *.printerms.com (set allow_custom_server_url to override)`. The override never relaxes the https rule. Installations that use `https://api.printerms.com` or `https://api.staging.printerms.com` need nothing.
- Added: local config keys `proxy_url` (`DCA_PROXY_URL` overrides it; an http, https or socks5 URL with a host and no path), `strict_tls` and `server_spki_sha256` (1 to 4 base64 SHA-256 digests of the server's SubjectPublicKeyInfo, required when `strict_tls` is true) are read and validated at load, and a malformed value fails config load. The standard `HTTP_PROXY` and `HTTPS_PROXY` variables never fill `proxy_url`; the cloud client applies them itself as described in the next entries.
- Changed: the cloud client, for API requests and signed update downloads alike, uses one dedicated transport (`internal/cloudtransport`, never `http.DefaultTransport`). An explicit `proxy_url` or `DCA_PROXY_URL`, the preferred setting, wins over the standard proxy environment: every cloud request goes through it, `NO_PROXY` does not apply, and a malformed value fails the request rather than falling back to a direct connection or to the environment. Without one the agent keeps honouring `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` exactly as before, so installations that use them need no change. With `strict_tls` only `proxy_url` / `DCA_PROXY_URL` counts and the proxy environment is ignored. Native Windows Setup, which has no `agent.json` yet, uses `DCA_PROXY_URL` from its own process environment for activation and device identity revocation, and the standard proxy environment without it.
- Changed: the API client refuses every redirect: a 3xx is a failed request whose error names only the target scheme and host, the target is never contacted, and it never reads as a rejected device token. It requires TLS 1.2 or later. A signed update download still follows only the release asset CDN redirect.
- Added: with `strict_tls` the verified certificate chain of the `server_url` host must contain a key from `server_spki_sha256` (the leaf or any CA of the chain), checked after normal chain validation, so the connection closes before a request is sent. Other hosts, such as the update artifact host, keep normal validation. `server_spki_sha256` without `strict_tls` pins nothing.
- Protocol and capabilities: none.
- Requires: nothing.

Disclosure impact: threat row G1 and the agent configuration description must state the printerms.com host rule for `server_url`, its local-only override, that an explicit `proxy_url` / `DCA_PROXY_URL` wins over the standard proxy environment, which the agent still honours without one and ignores under `strict_tls`, that it never follows an API redirect, and the optional `strict_tls` SPKI pinning of the `server_url` host. The proxy and TLS lines of `BIZTONSAGI-TAJEKOZTATO-HU.html`, `SECURITY-OPERATIONS-EN.html` and `CUSTOMER-IT-ONE-PAGER.md` name only `HTTPS_PROXY` and say "no pinning"; they must add `proxy_url` as the preferred explicit setting, that `strict_tls` ignores the proxy environment, and the optional pinning, with the group's notice sources; `docs/DCA/FIREWALL-EGRESS.md` is updated in this change.

- Added: the collector reads a Windows DPAPI-protected device token (`dpapi:v1:` followed by the standard base64 of a machine-scope `CryptProtectData` blob) next to the plaintext token, at start, in activation and in `--revoke-self`. A plaintext write keeps the earlier format (no prefix, no newline, 0600 outside Windows and the private ACL on Windows); when Windows writes the protected form instead is described in the DPAPI write entry below. Outside Windows a protected token, and on every platform an unknown `dpapi:` form, a malformed blob or a token file larger than 64 KiB, is an unreadable token that is never sent to the server: the collector treats it as not enrolled, and `--revoke-self` fails without contacting the server. Windows Setup, the removal boundary and `install.ps1` read both forms too (next entry), so every reader of this release accepts the protected form its writers produce.
- Protocol and capabilities: heartbeat health `token_storage` (`file`, or `dpapi` once converted, see the DPAPI write entry below) and `token_dpapi_read` (true on Windows, sent as false elsewhere). The backend posture storage of the scan-scope group already accepts both; older backends ignore them.
- Requires: nothing.

Disclosure impact: threat row E1/E2 and the device token description must state that Windows collectors from this release read a DPAPI-protected token next to the plaintext file (the DPAPI write entry below covers when they write it); updated with the group's notice sources.

- Added: native Windows Setup (install, upgrade, repair, orphaned state quarantine and the revocation of a replaced device identity), the removal boundary of a server-confirmed decommission and the legacy `install.ps1` read the device token in both stored forms, plaintext and `dpapi:v1:`. A protected token counts only when it unprotects on this machine to a well-formed `dca_live_` token, and only that plaintext token is revoked, hashed or compared; the blob itself never is. A corrupt or foreign blob is treated like a corrupt plaintext marker: a fresh invitation quarantines it, while update, uninstall and removal stop. The token marker read bound rises from 256 bytes to 4 KiB, so an orphaned installation's protected marker is quarantined unchanged. The protected form is written as described in the DPAPI write entry below.
- Changed: `install.ps1` checks after activation, after copying the approved token and while it waits for the service that the device token is usable (either form), not only that a non-empty file exists. Its install-mode check still treats any token file as an existing installation.
- Protocol and capabilities: none.
- Requires: nothing.

Disclosure impact: none beyond the previous entry; Setup and removal read the same two forms as the collector.

- Changed (internal, no behaviour change): the `selfremove` package builds macOS from its own files. The decommission marker protocol helpers (`protocolPaths`, `writeMarker`, `trustedMarker`, `validateHelperRequest`, `waitForCommit`, `removeIfPresent`) move from the Linux files to `helper_posix.go` (`linux || darwin`), the systemd parts stay in the `_linux.go` files, `stage_darwin.go` keeps today's macOS path (the legacy launchd cleaner, no privileged helper), and the generic fallbacks `helper_other.go` and `stage_unix_nonlinux.go` now exclude darwin. This prepares the macOS root decommission helper; `CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go vet ./...` passes and the marker protocol tests run on Linux and macOS.
- Protocol and capabilities: none.
- Requires: nothing.

Disclosure impact: none.

- Changed (DPAPI write): on Windows the device token is stored protected with DPAPI in machine scope (`dpapi:v1:` followed by the standard base64 of the `CryptProtectData` blob) instead of as a plaintext file. A fresh Windows Setup enrolment writes the protected form at once. The collector converts an existing plaintext token after an authenticated heartbeat of the running process, and only while no self-update transaction is pending (the probation record, and on Windows the update protocol markers: `selfupdate.PendingTransaction`), no Windows Setup upgrade holds it (`token-protection.hold` in the data directory, written by Setup before the new binary is installed and removed once the upgrade commits or is fully rolled back), and the installation was committed by a Setup from this release or later (`setup-reads-protected-token` next to the executable, readable by the collector). The last condition exists because Apps & Features uninstalls with the Setup that last installed the host, a self-update replaces only the collector, and an older Setup refuses to remove an installation whose token it cannot read: a host installed by an older Setup, or by `install.ps1`, keeps the plaintext token until the current Setup is run on it (as an upgrade or repair). The collector writes the protected token, reads it back and compares; a failed conversion keeps or restores the plaintext file and is not retried until the service restarts. A token rotation is written protected under the same conditions and as plaintext otherwise, for example during update probation. Linux, macOS and containers keep the private 0600 plaintext file.
- Protocol and capabilities: heartbeat `token_storage` is `dpapi` once the token file holds the protected form, `file` otherwise and always outside Windows. The backend posture storage already accepts both.
- Requires: nothing on the backend. Rollback: the reader of the protected form ships in this same release (entries above), and conversion waits for the end of every transaction that can restore an earlier binary automatically (self-update probation, Windows Setup upgrade), so an automatic rollback always finds a plaintext token, and it waits for an installed Setup that reads the protected form, so the Apps & Features uninstaller keeps working. A manual downgrade below this release after the conversion (uninstalling and installing an older agent over the kept state, or an older script; Windows Setup itself refuses a downgrade) cannot read the protected token: re-activate the agent, or before the downgrade write the token back as plaintext (an administrator can unprotect it with `[Security.Cryptography.ProtectedData]::Unprotect` in `LocalMachine` scope). Windows Setups older than this release must leave `AGENT_RELEASE_CATALOG` when it ships (`docs/DCA/dca_key_separation_runbook.md`).

Disclosure impact: threat rows E1/E2 and the device token description must state that Windows stores the device token DPAPI-protected in machine scope from this release (a fresh Setup at once; an installation upgraded or repaired with the current Setup after its first authenticated heartbeat outside an update transaction; a host only self-updated from an older Setup, or installed with `install.ps1`, keeps the private plaintext file until the current Setup runs), that the heartbeat reports the storage form, and that macOS and Linux keep the private 0600 file; updated with the group's notice sources.

- Changed (macOS non-root collector): `install.sh` runs the macOS collector LaunchDaemon as the hidden, login-less `_printerms` account (created with `dscl` when missing: a free system ID from 499 down to 400, shell `/usr/bin/false`, its own `_printerms` group; an existing account must have a UID below 500, that shell and that primary group). `agent.json` stays root-owned (`root:_printerms` 0640 in the `root:_printerms` 0750 `/Library/Application Support/PrinterMS/Agent`), so the collector can read but not change its configuration; its state moves to the new `Data` subdirectory (`_printerms` 0700), which `data_dir` now names. The update helper LaunchDaemon stays root, and a new root LaunchDaemon `com.printerms.agent.decommission` carries out a remote decommission: the collector writes empty request markers into `/Library/Application Support/PrinterMS/AgentRuntime` (`_printerms` 0700), and the helper (`--privileged-decommission-helper`) takes the collector UID only from the root-owned collector plist and every path it deletes from that plist, the root-owned config and the fixed layout, waits for the collector's commit and acknowledgement, then boots out and removes the collector, update and its own LaunchDaemons, the binary and every PrinterMS directory (the hidden account stays; `install.sh uninstall` removes it). The update helper accepts the request, manifest and candidate owned by root or by that collector UID with the same mode and type checks, opens them without following symlinks, and verifies, Gatekeeper-checks and installs only a copy staged in its root-only `AgentUpdate` directory; the root helpers' stderr logs move there from the collector-owned directory. The uninstaller revokes as `_printerms`, and `--uninstall` is accepted next to `uninstall`.
- Changed: existing macOS installs migrate when IT re-runs `install.sh` (macOS is not self-updated): the state next to `agent.json` is handed to `_printerms` while the directory is root-only and moved into `Data`, `data_dir` is rewritten, and the plists are replaced. Until then a macOS collector keeps running as root and removes itself with the legacy launchd cleaner. A macOS `data_dir` other than the default or `Data` stops `install.sh` before anything changes, with a localized message. Re-running an older `install.sh` restores the root collector (it keeps `data_dir`, so the state stays in `Data`).
- Protocol and capabilities: none.
- Requires: nothing on the backend; macOS self-update delivery stays disabled server-side. The native macOS smoke installs with `install.sh`, checks the `_printerms` layout, plays a remote decommission and runs `--uninstall`.

Disclosure impact: chapter 05 (run privileges and default locations) and threat row E2 must state that the macOS collector runs as the unprivileged `_printerms` account with a root-owned configuration and a root decommission helper, and that existing macOS installs switch when IT re-runs `install.sh`; row E1 covers the device token storage per platform; updated in the notice sources.

- Added: Windows tray icon `printerms-agent-tray.exe` (Program Files\PrinterMS\Tray, started for every user by the HKLM Run value "PrinterMS Agent Tray"). It runs unelevated, reads the collector service state and the public status file, shows active, standby, connecting, not connected, stopped or rejected with a coloured badge, notifies on a lasting stop, a lost or restored connection, a failover to this computer and an installed update, and offers check connection now, the status page shortcut of a link install, a copyable status report, restart service and repair or remove (both through UAC). It restarts itself when Setup replaces its file and exits when the agent is removed.
- Added: `status_file` (Windows Setup sets `C:\ProgramData\PrinterMS\AgentStatus\status.json`): the collector publishes its role, last and last attempted heartbeat, an unauthorized flag, printer count, discovery state, update mode and self-update state there after each heartbeat and discovery. Every local user may read it; it holds no token, address, range, printer identity or error text (`internal/publicstatus`, additive schema).
- Added: on Windows the collector sends a heartbeat when an interactive user signals the `Global\PrinterMS-Agent-CheckNow` event (at most every 30 seconds); users may only signal it and no data crosses.
- Changed: Setup keeps one maintenance copy, `C:\ProgramData\PrinterMS\Installer\Maintenance\PrinterMS-Agent-Maintenance.exe`, for Apps & Features and the tray instead of `PrinterMS-Agent-Setup.exe` in both Program Files and `Installer\Uninstall`; a committed installation removes the earlier copies. Its window says Repair instead of Update when it would reinstall the version the collector runs. `--restart-service` restarts the collector under the maintenance lock.
- Changed: uninstall and the remote decommission also remove the tray, its Run value and the status folder.
- Added: Setup `--no-tray` leaves the tray icon out (and removes one installed earlier); the choice is stored as `agent.json` `windows_tray: "disabled"`, kept by later runs without the flag, and `--tray` installs the icon again. The agent ignores the field.
- Protocol and capabilities: none (local only; no wire field, no heartbeat capability).
- Requires: nothing.

Disclosure impact: no new data leaves the machine. The security notice's Windows footprint (chapter 01 and the customer IT one-pager) must describe the tray process in each user session, the HKLM Run value, the Users-readable status file and its fields, the check-now event and the renamed maintenance copy; the AV/EDR allowlisting guide lists the tray executable.

## v1.10.0 (2026-10-12)

- Fixed: local printer compatibility checks use the selected display language consistently in console output, HTML reports, JSON descriptions and target validation; every released language requires a complete report catalog.

- Fixed: generated language checks accept Windows checkout line endings while detecting stale translations; updated the Setup build dependency source-map-js to 1.2.2 for its indexed source-map denial-of-service fix.

- Security: build the agent with Go 1.26.9 and x/net v0.60.0 to include the current standard-library and HTTP/2 security fixes. No protocol, capability or installation behavior changed.

- Native Setup bridge types and browser preview now follow the shared released-language registry, preserving the Hungarian fallback and installation language lock.

- Changed: Unix and legacy PowerShell installer messages are generated from shared release
  language catalogs and embedded into the verified scripts. Diagnostics, literal path data,
  early strict language validation and installation safeguards are preserved; additional
  languages can reorder shell arguments through validated positional formats. Uncatalogued
  messages and stale generated blocks fail checks. Requires a versioned RC and native OS
  qualification before stable publication.

- Changed: native Setup scan-range diagnostics use complete per-language catalogs with named
  parameters. Existing HU/EN wording and validation rules are retained; typed range causes
  remain available through error unwrapping in every language. Missing or mismatched message
  parameters block catalog loading and language generation.

- Changed: agent activation banners, CLI guidance and platform-specific activation commands
  use embedded per-language catalogs checked against the common release registry. Existing
  HU/EN output and literal device data are preserved; missing messages and format mismatches
  stop catalog loading. No protocol, capability or network behavior changed.

- Changed: native Setup language selection, locale formatting and agent language validation
  use the common generated release registry. Missing Setup translations block generation;
  HU/EN behavior and operation locking remain unchanged. Additional activation and script
  catalogs must be completed before releasing another language. A versioned RC and native
  Windows qualification are required before stable release.

- Added: native Windows Setup uses shared embedded HU/EN catalogs for installation, update,
  removal, rollback, trust checks and WebView2 guidance. The React and Win32 interfaces offer a
  language choice before the transaction starts; bootstrap-selected English is retained through
  the operation. English activation guidance, accessible document language/title and Windows
  Apps display name are included. Catalog/source checks and UI regressions prevent partial
  translations. Release pins, support codes, tenant/device identity and transaction safeguards
  are unchanged; a versioned RC and native Windows qualification are still required.

- Added: verified Windows bootstrap and legacy PowerShell commands forward the selected HU/EN
  display language and restore the invoking shell's previous language. Legacy installer guidance
  and native Setup range errors support English; unsupported explicit languages fail before
  installer operations. These installer changes require a versioned RC before stable release.

- Added: `PRINTERMS_LANGUAGE=hu|en` selects local Linux/macOS installer and agent activation
  messages. Docker run/update commands select the same activation language. Verified Unix web
  commands pass the selected language after hash verification; collector
  service configuration retains it. Hungarian remains the default; activation codes, identity,
  scan ranges, trust pins and protocol data are unchanged. This installer change requires an RC
  before a stable release under AGENT-VERSIONING.md.
- Added: the heartbeat reports the canonical `agent.json` scan ranges as `health.local_cidrs`, and the
  agent logs a warning naming the local ranges the cloud-managed scope does not cover (that scope
  overrides agent.json, so those printers were silently skipped). The web app lists the uncovered
  ranges on the network page and adopts them into Figyelt hálózatok after confirmation.
- Protocol and capabilities: new optional heartbeat field `health.local_cidrs` (at most 64 canonical
  IPv4 addresses or /16../32 CIDRs). No capability gate: older agents omit it and nothing is shown.
- Requires: nothing for the agent (an older backend ignores the field). The app view needs migration
  `20261008120000_dca_agent_local_cidrs`, then the backend, then the frontend.

- Fixed: the staging Windows Setup release qualification signs its approver in through Cognito and
  the API's application session instead of the retired Supabase Auth endpoint (release tooling
  only; the agent binary is unchanged).
- Changed: dependency updates (#323): gosnmp v1.45.0 (accepts a one-byte overdeclared OctetString
  length and decodes a zero-length OID as `.0.0`), wails v2.16.0, windigo v0.2.7, and
  golang.org/x/mod, net and sys.
- Fixed: a finisher's staple cartridge (supply type 32) no longer reads as a second toner, which
  discarded the whole supply snapshot of a monochrome Konica Minolta bizhub; finishing supply types
  map to `other`, ink (type 5) to toner.
- Added: Konica Minolta firmware from the first `prtInterpreterVersion` row, accepted only in the
  bizhub controller-firmware shape.
- Fixed: Brother scan meters use the table's total row (type 4) instead of adding it to the rows it
  already sums, skip unknown scan places, and are read even when the print counter blob is empty
  (document scanners).
- Changed: device walks (profile 3) keep the printer error bitmask and the Brother counter and
  maintenance records as hex instead of a digest; a value spelling the serial is still digested.
- Protocol and capabilities: device-walk bindings may use the `bytes_hex` type for the allowlisted
  packed numeric OIDs.
- Requires: the backend that accepts `bytes_hex` walk bindings must be deployed before agents with
  walk profile 3 upload walks.

Disclosure impact: the local `agent.json` scan ranges (at most 64) join the operational heartbeat data;
security notice 1.13 and the IT approval summary describe them. Device walks keep the same fields,
but three allowlisted packed numeric values are readable instead of digested, with no owner-entered
text. Display-language changes introduce no additional collection or network destinations.

## v1.9.0 (2026-10-04)

- Changed: Windows self-update waits longer where antivirus and slow networks interfere: the binary
  swap retries a locked file for 60 s (was 10 s), the collector service gets 90 s to stop and exit
  (was 30 s), and each SYSTEM-helper acknowledgement 90 s (was 10 s; WinVerifyTrust revocation
  checks can be slow). A stop that still times out is reported as `service_stop_timeout`.
- Added: an assignment may carry `retry_token`. A user retrying a failed update in the app sends a
  new token, which the agent treats as a new attempt instead of waiting out its local backoff (up to
  6 hours). While a retry downloads, the reported state moves from `failed` to `manifest_verified`.
- Added: when the signed update URL (`agent.printerms.com`) cannot be downloaded, the agent retries
  once through the authenticated API host (`/api/v1/dca/update-artifacts/v<version>/<file>`, no
  redirects). The signed size and SHA-256 still decide integrity; the reported failure detail stays
  the signed URL's. A site that allows only `api.printerms.com` now receives updates.
- Added: update failures carry an allowlisted `failure_detail` next to `failure_code` (dns,
  connect, tls, proxy, proxy_auth, http_403/404/5xx, timeout, redirect_refused, size, sha256,
  disk_full, access_denied, file_locked, service_stop_timeout, helper_missing/timeout/rejected,
  signature, other), so the app can tell the customer what to fix. Downloads report typed errors
  instead of matched error text; the Windows helper and update transaction record the same code.
  No URL, path or raw error leaves the host.
- Fixed: device walks redacted OBJECT IDENTIFIER values such as sysObjectID and hrDeviceType as
  IPv4 addresses (`<redacted ipv4 …>`), hiding the model identifier reviewers need. They are now
  recorded verbatim as fixture binding type `oid`; walk profile version 2.
- Fixed: device walks uploaded the Printer Port Monitor SNMP community name and printer name, and
  HP walks could carry the owner-assigned device name, location and asset number. These fields are
  now dropped; the server rejects a walk that contains them.
- Fixed: localized text from a Hungarian-panel printer (CP1250, e.g. Ricoh counter names) and HP PML
  strings (two-byte symbol-set prefix) were hashed as binary. They are decoded and then pass the
  usual text rules. Every non-empty serial field (standard, HP, Ricoh) becomes `SANITIZED-1`.
- Fixed: HP firmware falls back to fw-rom-datecode when fw-rom-revision is absent (LaserJet
  P2055dn), and HP vendor serial/model drop the PML prefix.
- Protocol and capabilities: heartbeat `health.update.failure_detail` (allowlisted); assignment
  `update.retry_token`; device-walk fixture binding type `"oid"` (server accepts only dotted OIDs
  that are not IPv4-shaped); walk profile version 2; download fallback route
  `GET /api/v1/dca/update-artifacts/{tag}/{file}` on the configured API origin. No new heartbeat
  capability: older backends ignore the new fields, and the fallback only runs after the signed URL
  failed.
- Requires: backend with #378 and #388 (migration `20261004150000_dca_update_failed_redelivery.sql`)
  deployed before the tag. An older backend rejects `oid` walk bindings and `failure_detail`. Once
  that backend is live it also rejects device walks from agents up to 1.8.0, which still send the
  SNMP community name.

Disclosure impact: the update status now carries an allowlisted failure cause (for example DNS,
certificate or locked file), and failed downloads may be retried through `api.printerms.com`; the
customer notice and the IT one-pager say so. Device walks collect less: profile v1 (agent 1.8.0)
uploaded the SNMP community name (`ppmPrinterSnmpCommunityName`), contrary to the notice's statement
that SNMP credentials are not part of cloud telemetry; this release restores that statement. The
three walks stored before the fix (two HP, one Ricoh) hold only the factory value `public`.

## v1.8.0 (2026-10-04)

- Changed: counters and toner can be read as often as every 60 minutes (was once a day; max stays
  90 days). Daily and longer cadences stay pinned to the report time; sub-daily ones run every N
  minutes. Advertised as `counter_interval_min_minutes: 60` in heartbeat health; agents without it
  keep clamping to daily.
- Added: counter delta suppression. A scheduled counter reading is uploaded only when a counter value,
  unit, split flag or counter rule changed, or the daily keep-alive is due. The billing-window anchor,
  priming, status catch-up and the on-demand `poll_counters` command are never suppressed.
- Changed: shadow trial definitions are read at most about once a day per printer (or on a forced
  poll), not on every sub-daily counter poll.
- Changed: a sub-daily counter or toner poll is spread across its interval (stable per-printer slot),
  and a sub-daily toner poll is delta-suppressed like status. Fleet-size interval stretching never
  applies to a cadence the owner set.

- Added: every counter reading carries `counter_rule`, the identity of the counter interpretation
  (compiled strategy, or signed rule plus a hash of its counter fields; stable across bundle
  renewals). The backend holds readings out of billing when it changes and the series breaks.
- Added: on-request device walks (`internal/devicewalk`): a bounded, paced, locally redacted SNMP
  walk of one known printer for a device-support request, uploaded to
  `POST /api/v1/dca/device-walks/{id}`. Compiled roots only (standard printer MIBs plus per-vendor
  counter/supply/firmware branches); serial, addresses, contacts and long values are redacted on the
  agent. Advertised as `device_walk_protocol: 1` in heartbeat health.
- Added: local policy `support.device_walks` / `DCA_DEVICE_WALKS` (`enabled` default, `disabled`
  stops advertising and refuses requests; the server cannot override it).
- Added: `printerms-agent --walk-device <ip> --walk-out <file>` writes exactly what a request would
  upload, locally, and sends nothing.
- Added: snmpfixture evidence level `field` (replayable, never certification evidence).
- Added: pre-sales compatibility check `printerms-agent --check <addresses|CIDRs> [--check-out
  file.html]` (`internal/precheck`): finds printers (max 4096 addresses), reads counters, toner and
  the error table with the compiled collectors and writes a local Hungarian HTML report plus JSON.
  Needs no config or enrollment, never contacts PrinterMS, never writes serial numbers.
- Added: shadow model definitions. A signed bundle with `"purpose": "shadow"` installs only in a
  separate store (`model-definitions-shadow.json`); its trial definitions are read beside the active
  collector during counter polls and uploaded as `shadow_counters` batches (never a reported,
  billed or displayed value; baselines untouched). The active store now rejects shadow bundles and
  vice versa. Advertised as `model_definition_shadow_protocol: 1`; fetched from
  `GET /api/v1/dca/model-definitions/shadow` when the heartbeat announces
  `model_definitions_shadow_digest`.
- Changed: status snapshots no longer carry the operational state (`device_status`: idle, printing,
  warmup, ...). It is still read locally, but no screen used it and a busy printer flipping between
  idle and printing re-uploaded its status on almost every 15-minute poll. Faults still upload at
  once as error bits, panel text and alerts. The field stays in the wire format; the server ignores it.
- Changed: agent releases follow [AGENT-VERSIONING.md](../docs/DCA/AGENT-VERSIONING.md), enforced by
  `scripts/agent-version-check.sh` in `agent-release.yml`.
- Added (tooling, not in the shipped agent): `printerms-modeldefs-sign -message-out/-signature` for
  Cloud KMS detached signatures, and `printerms-modeldefs-gate`, the fixture-evidence gate for
  model-definition rules in `agent/modeldefs/definitions/`; `-shadow` checks trial rules in
  `agent/modeldefs/shadow/`, published with `scripts/model-definitions-publish.sh publish shadow`.
- Protocol and capabilities: counter readings carry `counter_rule`; new heartbeat health fields
  `device_walk_protocol: 1`, `model_definition_shadow_protocol: 1`, `counter_interval_min_minutes:
  60`; new telemetry kind `shadow_counters`; device-walk upload `POST /api/v1/dca/device-walks/{id}`;
  shadow bundle fetch `GET /api/v1/dca/model-definitions/shadow`; status `device_status` no longer
  sent (field kept). The embedded model-definition trust root is the 2-of-3 set `modeldefs-a-2026`,
  `modeldefs-b-2026` (Cloud KMS) and the offline `modeldefs-recovery-2026` (#329, #354).
- Requires: backend and frontend from main at or after #363 deployed to production first
  (migrations through 20261003170000). Nothing else.

Disclosure impact: one-time redacted device walks on request or by the opt-in device support
program, shadow trial-rule counter reads, hourly counter/toner cadence, and the dropped operational
state. Covered by PMS-DCA-SEC-HU 1.11 and the IT one-pager.

## v1.7.3 (2026-10-01)

- Fixed: Konica Minolta single-color and two-color pages count as color; mono models report black
  toner, color models all four (#318).

## v1.7.2 (2026-09-29)

- Fixed: Konica Minolta color models report separate mono and color counters; supply tables are
  re-read row by row when a printer answers in fragments; a colorless single supply is black (#309).

## v1.7.1 (2026-09-28)

- Fixed: Ricoh near-empty toner sentinel, Hungarian supply names, IPP toner fallback; added printer
  firmware (#300). Self-update downloads from `agent.printerms.com` with retry backoff (#298, #301,
  #305).

## Before v1.7.1

Versions 0.1.0 to 1.7.0 (2026-07-02 to 2026-09-26) predate this policy. Their numbers do not follow
its rules and they have no changelog entries; see the `agent-v*` git tags. Agents up to 1.7.0
cannot self-update and need one manual reinstall.

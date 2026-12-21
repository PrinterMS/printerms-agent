# Model-definition rules

One signed-bundle rule per file, named `<id>.json`, in the strict format that
`modeldefs.DecodeDefinition` (`internal/modeldefs`) accepts. A rule is data, not code: it can only
select compiled collectors or bounded private-enterprise reads.

Adding or changing a rule:

1. Add the evidence to `internal/snmp/testdata/corpus/`: one `certified` fixture, or
   `captured` fixtures from at least two devices (distinct `counter_reference_id`). Each fixture
   embeds the exact rule in its `definition` field (`printerms-fixture-capture -definition`).
2. Add or change the rule file here in the same pull request. CI runs
   `go test ./internal/rulegate` (evidence gate) and the fixture replay.
3. After merge, wait at least 24 hours. PrinterMS then publishes the bundle as a canary and
   later promotes it.

Changing an existing rule changes its identity for the gate: refresh its fixtures' embedded
definition in the same pull request. Removing a rule takes effect at the next publish.

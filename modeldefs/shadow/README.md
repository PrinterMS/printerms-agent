# Shadow (trial) model-definition rules

A trial rule is evaluated by agents **next to** their active collectors and never changes a
reported, billed or displayed value.
Same strict format as [../definitions](../definitions/README.md), one `<id>.json` per rule.

1. Add the trial here in a pull request. CI runs `go test ./internal/rulegate`: the rule must
   compile and its id must not be an active rule's id (a trial of a changed rule gets a new id).
   No fixture evidence is needed yet; collecting it is the point of the trial.
2. After merge, wait at least 24 hours. PrinterMS then publishes the shadow bundle; its API must
   run with `DCA_MODEL_DEFINITIONS=stable+shadow` (or `canary:<pct>+shadow`).
3. PrinterMS watches the results (`GET /api/v1/dca/shadow-definitions`, platform admins only).
   Promotion needs 14 days, 2 devices, at least one checked independent reading, no disagreement
   and no invariant violation.
4. To promote, move the rule to `../definitions/` with its fixtures (the normal evidence gate
   applies) and delete it here.

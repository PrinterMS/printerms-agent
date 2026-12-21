package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
)

// ADR-0071
func (p collectorPlan) counterRule() string {
	if p.ruleID == "" {
		rule := "builtin:" + p.counterStrategy + ":mono=" + strconv.FormatBool(p.mapTotalToMono)
		if p.selectionRev > 0 {
			rule += ":sel=" + strconv.Itoa(p.selectionRev)
		}
		return rule
	}
	fields, err := json.Marshal(struct {
		Strategy string `json:"s"`
		Mono     bool   `json:"m"`
		Scalar   any    `json:"c,omitempty"`
		Indexed  any    `json:"i,omitempty"`
		Revision int    `json:"v,omitempty"`
	}{p.counterStrategy, p.totalIsMono, p.scalarCounter, p.indexedCounter, p.selectionRev})
	if err != nil {
		return "rule:" + p.ruleID
	}
	sum := sha256.Sum256(fields)
	rule := "rule:" + p.ruleID
	if len(rule) > 80 {
		rule = rule[:80]
	}
	return rule + ":" + hex.EncodeToString(sum[:])[:12]
}

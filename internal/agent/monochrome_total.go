package agent

import "strings"

// ADR-0065
var compiledMonochromeTotalModels = []struct {
	manufacturer      string
	model             string
	sysObjectIDPrefix string
}{
	{manufacturer: "Ricoh", model: "RICOH IM 550", sysObjectIDPrefix: "1.3.6.1.4.1.367"},
}

func hasCompiledMonochromeTotalCertification(d *device) bool {
	if d == nil {
		return false
	}
	manufacturer := normalizedIdentityText(d.manufacturer)
	model := normalizedIdentityText(d.model)
	sysObjectID := strings.TrimPrefix(strings.TrimSpace(d.sysObjectID), ".")
	for _, candidate := range compiledMonochromeTotalModels {
		if strings.EqualFold(manufacturer, candidate.manufacturer) &&
			strings.EqualFold(model, candidate.model) &&
			oidWithinPrefix(sysObjectID, candidate.sysObjectIDPrefix) {
			return true
		}
	}
	return false
}

func normalizedIdentityText(value string) string {
	return strings.Join(strings.Fields(value), " ")
}

func oidWithinPrefix(oid, prefix string) bool {
	prefix = strings.TrimPrefix(strings.TrimSpace(prefix), ".")
	return oid == prefix || strings.HasPrefix(oid, prefix+".")
}

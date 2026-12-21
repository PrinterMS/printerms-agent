package generate

import (
	"encoding/binary"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/PrinterMS/printerms-agent/internal/golden"
	"github.com/PrinterMS/printerms-agent/internal/modeldefs"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
	"github.com/PrinterMS/printerms-agent/internal/snmpfixture"
)

type model struct {
	id         string
	notes      string
	device     snmpfixture.Device
	definition *modeldefs.Definition
	values     map[string]snmp.PDU
}

func newModel(id string, device snmpfixture.Device, notes string) *model {
	return &model{id: id, notes: notes, device: device, values: map[string]snmp.PDU{}}
}

func (m *model) variant(id, notes string) *model {
	return &model{id: id, notes: notes, device: m.device, definition: m.definition, values: maps.Clone(m.values)}
}

func (m *model) integer(oid string, value int64) *model {
	m.values[oid] = snmp.IntPDU(oid, value)
	return m
}

func (m *model) text(oid, value string) *model {
	m.values[oid] = snmp.StrPDU(oid, value)
	return m
}

func (m *model) objectID(oid, value string) *model {
	m.values[oid] = snmp.OIDPDU(oid, value)
	return m
}

func (m *model) raw(oid string, value []byte) *model {
	m.values[oid] = snmp.BytesPDU(oid, value)
	return m
}

func (m *model) without(roots ...string) *model {
	for oid := range m.values {
		for _, root := range roots {
			if oid == root || strings.HasPrefix(oid, root+".") {
				delete(m.values, oid)
			}
		}
	}
	return m
}

func (m *model) pdus() []snmp.PDU {
	out := slices.Collect(maps.Values(m.values))
	slices.SortFunc(out, func(a, b snmp.PDU) int { return golden.CompareOIDs(a.OID, b.OID) })
	return out
}

func (m *model) input() golden.Input {
	in := golden.Input{Device: m.device, Definition: m.definition}
	if value, ok := m.values[snmp.OIDSysObjectID]; ok {
		in.SysObjectID = string(value.Bytes)
	}
	if value, ok := m.values[snmp.OIDSysDescr]; ok {
		in.SysDescr = string(value.Bytes)
	}
	return in
}

type supplyRow struct {
	index    int
	colorant int64
	kind     int64
	name     string
	unit     int64
	max      int64
	level    int64
}

const suppliesEntry = "1.3.6.1.2.1.43.11.1.1"

func (m *model) supplies(rows ...supplyRow) *model {
	for _, row := range rows {
		cell := func(column int) string { return fmt.Sprintf("%s.%d.1.%d", suppliesEntry, column, row.index) }
		m.integer(cell(3), row.colorant)
		m.integer(cell(4), 3)
		m.integer(cell(5), row.kind)
		m.text(cell(6), row.name)
		m.integer(cell(7), row.unit)
		m.integer(cell(8), row.max)
		m.integer(cell(9), row.level)
	}
	return m
}

func (m *model) colorants(names ...string) *model {
	for i, name := range names {
		m.text(fmt.Sprintf("1.3.6.1.2.1.43.12.1.1.4.1.%d", i+1), name)
	}
	return m
}

type alertRow struct {
	index                           int
	severity, training, group, code int64
	text                            string
}

func (m *model) alerts(rows ...alertRow) *model {
	for _, row := range rows {
		cell := func(column int) string { return fmt.Sprintf("1.3.6.1.2.1.43.18.1.1.%d.1.%d", column, row.index) }
		m.integer(cell(2), row.severity)
		m.integer(cell(3), row.training)
		m.integer(cell(4), row.group)
		m.integer(cell(7), row.code)
		m.text(cell(8), row.text)
	}
	return m
}

func (m *model) console(lines ...string) *model {
	for i, line := range lines {
		m.text(fmt.Sprintf("1.3.6.1.2.1.43.16.5.1.2.1.%d", i+1), line)
	}
	return m
}

func brotherRecords(records ...[2]int64) []byte {
	var out []byte
	for _, record := range records {
		cell := []byte{byte(record[0]), 0x01, 0x04, 0, 0, 0, 0}
		binary.BigEndian.PutUint32(cell[3:], uint32(record[1]))
		out = append(out, cell...)
	}
	return append(out, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF)
}

func hpText(text string) []byte { return append([]byte{0x00, 0x15}, text...) }

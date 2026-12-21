package snmp

const (
	OIDSysDescr    = "1.3.6.1.2.1.1.1.0"
	OIDSysObjectID = "1.3.6.1.2.1.1.2.0"
	OIDSysUpTime   = "1.3.6.1.2.1.1.3.0"

	OIDHrDeviceDescr               = "1.3.6.1.2.1.25.3.2.1.3.1"
	OIDHrPrinterStatus             = "1.3.6.1.2.1.25.3.5.1.1.1"
	OIDHrPrinterDetectedErrorState = "1.3.6.1.2.1.25.3.5.1.2.1"

	OIDPrtGeneralSerialNumberColumn = "1.3.6.1.2.1.43.5.1.1.17"
	OIDPrtGeneralSerialNumber       = OIDPrtGeneralSerialNumberColumn + ".1"
	OIDPrtMarkerLifeCountColumn     = "1.3.6.1.2.1.43.10.2.1.4"
	OIDPrtMarkerCounterUnitColumn   = "1.3.6.1.2.1.43.10.2.1.3"
	OIDPrtMarkerLifeCount           = OIDPrtMarkerLifeCountColumn + ".1.1"
	OIDPrtMarkerCounterUnit         = OIDPrtMarkerCounterUnitColumn + ".1.1"
	OIDPrtMarkerProcessColors       = "1.3.6.1.2.1.43.10.2.1.6"
	OIDPrtMarkerSpotColors          = "1.3.6.1.2.1.43.10.2.1.7"
)

const (
	ColSuppliesType         = "1.3.6.1.2.1.43.11.1.1.5"
	ColSuppliesDescription  = "1.3.6.1.2.1.43.11.1.1.6"
	ColSuppliesSupplyUnit   = "1.3.6.1.2.1.43.11.1.1.7"
	ColSuppliesMaxCapacity  = "1.3.6.1.2.1.43.11.1.1.8"
	ColSuppliesLevel        = "1.3.6.1.2.1.43.11.1.1.9"
	ColSuppliesColorantIdx  = "1.3.6.1.2.1.43.11.1.1.3"
	OIDPrtMarkerColorantVal = "1.3.6.1.2.1.43.12.1.1.4"
)

// ADR-0118
var supplyTypeClass = map[int64]string{
	3:  "toner",
	5:  "toner",
	6:  "toner",
	21: "toner",
	9:  "drum",
	10: "drum",
	11: "fuser",
	15: "fuser",
	22: "fuser",
	4:  "waste",
	8:  "waste",
	14: "waste",
	18: "waste",
	24: "waste",
	26: "waste",
	17: "fuser",
	19: "fuser",
	16: "other",
	23: "other",
	25: "other",
	27: "other",
	28: "other",
	29: "other",
	30: "other",
	31: "other",
	32: "other",
	33: "other",
	34: "other",
}

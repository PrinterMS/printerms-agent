package proto

import "testing"

func TestCapabilityReadingAcceptsOnlyAllowedCombinations(t *testing.T) {
	type combo struct{ metric, state, source, reason string }
	accepted := []combo{
		{CapabilityMetricCounter, CapabilityStateAvailable, CapabilitySourceStandardMIB, CapabilityReasonAvailable},
		{CapabilityMetricCounter, CapabilityStateAvailable, CapabilitySourceVendorMIB, CapabilityReasonAvailable},
		{CapabilityMetricCounter, CapabilityStateAvailable, CapabilitySourceStandardAndVendor, CapabilityReasonAvailable},
		{CapabilityMetricCounter, CapabilityStateAvailable, CapabilitySourceIPP, CapabilityReasonAvailable},
		{CapabilityMetricCounter, CapabilityStateUnavailable, CapabilitySourceNone, CapabilityReasonNoUsableValue},
		{CapabilityMetricCounter, CapabilityStateError, CapabilitySourceStandardMIB, CapabilityReasonCollectionError},
		{CapabilityMetricCounter, CapabilityStatePartial, CapabilitySourceVendorMIB, CapabilityReasonSplitOnly},
		{CapabilityMetricCounter, CapabilityStatePartial, CapabilitySourceStandardMIB, CapabilityReasonCounterUnitSheets},
		{CapabilityMetricCounter, CapabilityStatePartial, CapabilitySourceIPP, CapabilityReasonCounterUnitUnknown},

		{CapabilityMetricToner, CapabilityStateAvailable, CapabilitySourceStandardMIB, CapabilityReasonAvailable},
		{CapabilityMetricToner, CapabilityStateAvailable, CapabilitySourceVendorMIB, CapabilityReasonAvailable},
		{CapabilityMetricToner, CapabilityStateAvailable, CapabilitySourceStandardFallback, CapabilityReasonAvailable},
		{CapabilityMetricToner, CapabilityStateAvailable, CapabilitySourceIPP, CapabilityReasonAvailable},
		{CapabilityMetricToner, CapabilityStateUnavailable, CapabilitySourceNone, CapabilityReasonNoUsableValue},
		{CapabilityMetricToner, CapabilityStateError, CapabilitySourceVendorMIB, CapabilityReasonCollectionError},
		{CapabilityMetricToner, CapabilityStatePartial, CapabilitySourceStandardMIB, CapabilityReasonQualitativeOnly},
		{CapabilityMetricToner, CapabilityStatePartial, CapabilitySourceStandardFallback, CapabilityReasonTonerIdentityAmbiguous},

		{CapabilityMetricErrors, CapabilityStateAvailable, CapabilitySourcePrinterMIB, CapabilityReasonAvailable},
		{CapabilityMetricErrors, CapabilityStateAvailable, CapabilitySourceHostResources, CapabilityReasonAvailable},
		{CapabilityMetricErrors, CapabilityStateAvailable, CapabilitySourceVendorMIB, CapabilityReasonAvailable},
		{CapabilityMetricErrors, CapabilityStateAvailable, CapabilitySourceCombined, CapabilityReasonAvailable},
		{CapabilityMetricErrors, CapabilityStateAvailable, CapabilitySourceIPP, CapabilityReasonAvailable},
		{CapabilityMetricErrors, CapabilityStateUnavailable, CapabilitySourceNone, CapabilityReasonNoUsableValue},
		{CapabilityMetricErrors, CapabilityStateError, CapabilitySourcePrinterMIB, CapabilityReasonCollectionError},
		{CapabilityMetricErrors, CapabilityStatePartial, CapabilitySourceCombined, CapabilityReasonCodeNotObserved},
		{CapabilityMetricErrors, CapabilityStatePartial, CapabilitySourcePrinterMIB, CapabilityReasonAlertTableUnavailable},
		{CapabilityMetricErrors, CapabilityStatePartial, CapabilitySourceHostResources, CapabilityReasonAlertTableTruncated},
	}
	rejected := []combo{
		{CapabilityMetricCounter, CapabilityStateAvailable, CapabilitySourceStandardFallback, CapabilityReasonAvailable},
		{CapabilityMetricCounter, CapabilityStateAvailable, CapabilitySourcePrinterMIB, CapabilityReasonAvailable},
		{CapabilityMetricCounter, CapabilityStateAvailable, CapabilitySourceHostResources, CapabilityReasonAvailable},
		{CapabilityMetricCounter, CapabilityStateAvailable, CapabilitySourceCombined, CapabilityReasonAvailable},
		{CapabilityMetricCounter, CapabilityStatePartial, CapabilitySourceStandardMIB, CapabilityReasonQualitativeOnly},
		{CapabilityMetricCounter, CapabilityStatePartial, CapabilitySourceStandardMIB, CapabilityReasonTonerIdentityAmbiguous},
		{CapabilityMetricCounter, CapabilityStatePartial, CapabilitySourceStandardMIB, CapabilityReasonCodeNotObserved},

		{CapabilityMetricToner, CapabilityStateAvailable, CapabilitySourceStandardAndVendor, CapabilityReasonAvailable},
		{CapabilityMetricToner, CapabilityStateAvailable, CapabilitySourcePrinterMIB, CapabilityReasonAvailable},
		{CapabilityMetricToner, CapabilityStateAvailable, CapabilitySourceCombined, CapabilityReasonAvailable},
		{CapabilityMetricToner, CapabilityStatePartial, CapabilitySourceStandardMIB, CapabilityReasonSplitOnly},
		{CapabilityMetricToner, CapabilityStatePartial, CapabilitySourceStandardMIB, CapabilityReasonCounterUnitSheets},
		{CapabilityMetricToner, CapabilityStatePartial, CapabilitySourceStandardMIB, CapabilityReasonAlertTableTruncated},

		{CapabilityMetricErrors, CapabilityStateAvailable, CapabilitySourceStandardMIB, CapabilityReasonAvailable},
		{CapabilityMetricErrors, CapabilityStateAvailable, CapabilitySourceStandardFallback, CapabilityReasonAvailable},
		{CapabilityMetricErrors, CapabilityStateAvailable, CapabilitySourceStandardAndVendor, CapabilityReasonAvailable},
		{CapabilityMetricErrors, CapabilityStatePartial, CapabilitySourcePrinterMIB, CapabilityReasonQualitativeOnly},
		{CapabilityMetricErrors, CapabilityStatePartial, CapabilitySourcePrinterMIB, CapabilityReasonCounterUnitUnknown},

		{CapabilityMetricCounter, CapabilityStateAvailable, CapabilitySourceStandardMIB, CapabilityReasonNoUsableValue},
		{CapabilityMetricCounter, CapabilityStateUnavailable, CapabilitySourceNone, CapabilityReasonAvailable},
		{CapabilityMetricCounter, CapabilityStateError, CapabilitySourceStandardMIB, CapabilityReasonSplitOnly},
		{CapabilityMetricCounter, CapabilityStatePartial, CapabilitySourceStandardMIB, CapabilityReasonCollectionError},
		{CapabilityMetricToner, CapabilityStatePartial, CapabilitySourceStandardMIB, CapabilityReasonAvailable},
		{CapabilityMetricErrors, CapabilityStateAvailable, CapabilitySourcePrinterMIB, CapabilityReasonCodeNotObserved},

		{"unknown", CapabilityStateAvailable, CapabilitySourceStandardMIB, CapabilityReasonAvailable},
		{CapabilityMetricCounter, "unknown", CapabilitySourceStandardMIB, CapabilityReasonAvailable},
		{CapabilityMetricCounter, CapabilityStateAvailable, "unknown", CapabilityReasonAvailable},
		{CapabilityMetricCounter, CapabilityStateAvailable, CapabilitySourceStandardMIB, "unknown"},
		{"", "", "", ""},
	}
	for _, c := range accepted {
		if !validCapabilityCombination(CapabilityReading{Metric: c.metric, State: c.state, Source: c.source, Reason: c.reason}) {
			t.Errorf("%+v rejected, want accepted", c)
		}
	}
	for _, c := range rejected {
		if validCapabilityCombination(CapabilityReading{Metric: c.metric, State: c.state, Source: c.source, Reason: c.reason}) {
			t.Errorf("%+v accepted, want rejected", c)
		}
	}
}

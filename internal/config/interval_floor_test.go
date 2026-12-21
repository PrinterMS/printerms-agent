package config

import "testing"

func TestCounterAndTonerIntervalsAcceptHourly(t *testing.T) {
	if MinCounterIntervalMinutes != 60 || MinSupplyIntervalMinutes != 60 {
		t.Fatalf("interval floors = %d/%d, want 60/60", MinCounterIntervalMinutes, MinSupplyIntervalMinutes)
	}
	cfg := writeAndLoad(t, `{"server_url":"https://api.printerms.com","data_dir":".",`+
		`"intervals":{"counters_minutes":60,"supplies_minutes":120}}`)
	if cfg.Intervals.CountersMinutes != 60 || cfg.Intervals.SuppliesMinutes != 120 {
		t.Fatalf("sub-daily intervals not kept: %+v", cfg.Intervals)
	}
	cfg = writeAndLoad(t, `{"server_url":"https://api.printerms.com","data_dir":".",`+
		`"intervals":{"counters_minutes":5,"supplies_minutes":59}}`)
	if cfg.Intervals.CountersMinutes != 60 || cfg.Intervals.SuppliesMinutes != 60 {
		t.Fatalf("intervals below an hour not clamped: %+v", cfg.Intervals)
	}
	cfg = writeAndLoad(t, `{"server_url":"https://api.printerms.com","data_dir":"."}`)
	if cfg.Intervals.CountersMinutes != DefaultCounterIntervalMinutes ||
		cfg.Intervals.SuppliesMinutes != DefaultSupplyIntervalMinutes {
		t.Fatalf("default cadence is not daily: %+v", cfg.Intervals)
	}
}

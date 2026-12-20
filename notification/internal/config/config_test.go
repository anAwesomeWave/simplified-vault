package config

import "testing"

func TestMetricsAddr(t *testing.T) {
	for _, tc := range []struct {
		value string
		set   bool
		want  string
		ok    bool
	}{
		{"", false, ":9000", true},
		{"", true, "", true},
		{"0.0.0.0:9100", true, "0.0.0.0:9100", true},
		{"9000", true, "", false},
	} {
		if tc.set {
			t.Setenv("METRICS_ADDR", tc.value)
		}
		cfg, err := Load()
		if (err == nil) != tc.ok || (tc.ok && cfg.MetricsAddr != tc.want) {
			t.Fatalf("METRICS_ADDR=%q (set %v): addr %q, err %v", tc.value, tc.set, cfg.MetricsAddr, err)
		}
	}
}

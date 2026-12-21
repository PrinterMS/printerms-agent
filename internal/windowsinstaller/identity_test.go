package windowsinstaller

import "testing"

func TestIdentityProvenanceRequiresExactChannelOriginPair(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		provenance identityProvenance
		wantError  bool
	}{
		{
			name:       "production",
			provenance: newIdentityProvenance(ReleaseChannelProduction, "https://api.printerms.com"),
		},
		{
			name:       "staging",
			provenance: newIdentityProvenance(ReleaseChannelStaging, "https://api-staging.printerms.com"),
		},
		{
			name:       "development loopback",
			provenance: newIdentityProvenance(ReleaseChannelDevelopment, "http://127.0.0.1:8080"),
		},
		{
			name:       "production channel with staging origin",
			provenance: newIdentityProvenance(ReleaseChannelProduction, "https://api-staging.printerms.com"),
			wantError:  true,
		},
		{
			name:       "staging channel with the retired domain-mapping origin",
			provenance: newIdentityProvenance(ReleaseChannelStaging, "https://api.staging.printerms.com"),
			wantError:  true,
		},
		{
			name:       "staging channel with production origin",
			provenance: newIdentityProvenance(ReleaseChannelStaging, "https://api.printerms.com"),
			wantError:  true,
		},
		{
			name:       "missing channel",
			provenance: newIdentityProvenance("", "https://api.printerms.com"),
			wantError:  true,
		},
		{
			name:       "unexpected production path",
			provenance: newIdentityProvenance(ReleaseChannelProduction, "https://api.printerms.com/revoke"),
			wantError:  true,
		},
		{
			name:       "development non-loopback",
			provenance: newIdentityProvenance(ReleaseChannelDevelopment, "http://api.printerms.com"),
			wantError:  true,
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			err := test.provenance.validate()
			if (err != nil) != test.wantError {
				t.Fatalf("identityProvenance.validate() error = %v, wantError = %v", err, test.wantError)
			}
		})
	}
}

func TestIdentityProvenanceRejectsNonCanonicalPersistedValues(t *testing.T) {
	t.Parallel()

	for _, provenance := range []identityProvenance{
		{Channel: "Production", ServerURL: "https://api.printerms.com"},
		{Channel: ReleaseChannelProduction, ServerURL: " https://api.printerms.com"},
	} {
		if err := provenance.validate(); err == nil {
			t.Fatalf("non-canonical provenance accepted: %+v", provenance)
		}
	}
}

func TestIdentityProvenanceFromConfigInfersOnlyExactLegacyOrigins(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name        string
		channel     string
		serverURL   string
		wantChannel string
		wantError   bool
	}{
		{name: "legacy production", serverURL: "https://api.printerms.com", wantChannel: ReleaseChannelProduction},
		{name: "legacy staging", serverURL: "https://api-staging.printerms.com", wantChannel: ReleaseChannelStaging},
		{name: "explicit development", channel: ReleaseChannelDevelopment, serverURL: "http://127.0.0.1:8080", wantChannel: ReleaseChannelDevelopment},
		{name: "retired staging origin rejected", serverURL: "https://api.staging.printerms.com", wantError: true},
		{name: "implicit development rejected", serverURL: "http://127.0.0.1:8080", wantError: true},
		{name: "legacy trailing slash rejected", serverURL: "https://api.printerms.com/", wantError: true},
		{name: "unknown origin rejected", serverURL: "https://customer.example", wantError: true},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			provenance, err := identityProvenanceFromConfig(test.channel, test.serverURL)
			if (err != nil) != test.wantError {
				t.Fatalf("identityProvenanceFromConfig() error = %v, wantError = %v", err, test.wantError)
			}
			if err == nil && provenance.Channel != test.wantChannel {
				t.Fatalf("inferred channel = %q, want %q", provenance.Channel, test.wantChannel)
			}
		})
	}
}

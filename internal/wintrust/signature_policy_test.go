package wintrust

import "testing"

func TestValidateSingleVerifiedSignature(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name                string
		verifiedIndex       uint32
		secondarySignatures uint32
		wantError           bool
	}{
		{name: "primary signature only"},
		{name: "unexpected verified signature", verifiedIndex: 1, wantError: true},
		{name: "secondary signature", secondarySignatures: 1, wantError: true},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			err := validateSingleVerifiedSignature(
				testCase.verifiedIndex,
				testCase.secondarySignatures,
			)
			if (err != nil) != testCase.wantError {
				t.Fatalf("validateSingleVerifiedSignature() error = %v, wantError = %v", err, testCase.wantError)
			}
		})
	}
}

func TestValidateSingleSignerEnvelope(t *testing.T) {
	t.Parallel()

	for _, testCase := range []struct {
		name      string
		count     uint32
		wantError bool
	}{
		{name: "one signer", count: 1},
		{name: "no signer", wantError: true},
		{name: "multiple signers", count: 2, wantError: true},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			err := validateSingleSignerEnvelope(testCase.count)
			if (err != nil) != testCase.wantError {
				t.Fatalf("validateSingleSignerEnvelope() error = %v, wantError = %v", err, testCase.wantError)
			}
		})
	}
}

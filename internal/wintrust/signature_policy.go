package wintrust

import "errors"

func validateSingleVerifiedSignature(verifiedIndex, secondarySignatures uint32) error {
	if verifiedIndex != 0 {
		return errors.New("signature policy selected an unexpected Authenticode signature")
	}
	if secondarySignatures != 0 {
		return errors.New("executables with multiple Authenticode signatures are not accepted")
	}
	return nil
}

func validateSingleSignerEnvelope(signerCount uint32) error {
	if signerCount != 1 {
		return errors.New("the Authenticode envelope must contain exactly one signer")
	}
	return nil
}

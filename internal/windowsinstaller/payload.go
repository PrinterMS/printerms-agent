package windowsinstaller

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

const maximumAgentPayloadBytes = 128 << 20

func VerifyPayload(payload []byte, expectedSHA256 string) error {
	if len(payload) == 0 {
		return errors.New(setupText("setup.setupDoesNotContainAnAgentExecutable"))
	}
	if len(payload) > maximumAgentPayloadBytes {
		return fmt.Errorf(setupText("setup.theEmbeddedAgentExceedsTheDMiBSizeLimit"), maximumAgentPayloadBytes>>20)
	}
	if len(payload) < 2 || payload[0] != 'M' || payload[1] != 'Z' {
		return errors.New(setupText("setup.theEmbeddedFileIsNotAWindowsExecutable"))
	}
	digest := sha256.Sum256(payload)
	actual := hex.EncodeToString(digest[:])
	expected := strings.ToLower(strings.TrimSpace(expectedSHA256))
	if actual != expected {
		return fmt.Errorf(setupText("setup.embeddedAgentSHA256VerificationFailedReceivedSExpected"), actual, expected)
	}
	return nil
}

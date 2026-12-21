package deviceauth

import (
	"embed"

	"github.com/PrinterMS/printerms-agent/internal/displaylanguage"
)

type activationMessages struct {
	CodeBanner, ApprovedBanner, DeniedBanner, DormantBanner, CodeAgain, SetupFooter, NativeCommand, ContainerCommand, WindowsCommand string
}

//go:embed activation-messages.*.json
var activationCatalogFiles embed.FS

var activationCatalog = displaylanguage.MustLoadCatalog[activationMessages](activationCatalogFiles, "activation-messages")

func currentActivationMessages() activationMessages {
	return activationCatalog[displaylanguage.Current()]
}

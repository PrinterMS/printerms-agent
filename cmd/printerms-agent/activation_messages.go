package main

import (
	"embed"

	"github.com/PrinterMS/printerms-agent/internal/displaylanguage"
)

type activationCommandMessages struct {
	AdministratorRequired, Activated, ResumeFailed, CodeUnavailable, Expired string
}

//go:embed activation-command-messages.*.json
var activationCommandCatalogFiles embed.FS

var activationCommandCatalog = displaylanguage.MustLoadCatalog[activationCommandMessages](activationCommandCatalogFiles, "activation-command-messages")

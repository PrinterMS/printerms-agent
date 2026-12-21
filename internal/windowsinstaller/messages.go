package windowsinstaller

import (
	"embed"
	"encoding/json"
	"fmt"

	"github.com/PrinterMS/printerms-agent/internal/displaylanguage"
)

//go:embed messages.*.json
var setupMessageFiles embed.FS

var setupMessages = loadSetupMessages()

func loadSetupMessages() map[displaylanguage.Language]map[string]string {
	catalogs := make(map[displaylanguage.Language]map[string]string)
	for _, language := range displaylanguage.Supported() {
		content, err := setupMessageFiles.ReadFile("messages." + string(language) + ".json")
		if err != nil {
			panic(fmt.Errorf("embedded Setup catalog: %w", err))
		}
		var catalog map[string]string
		if err := json.Unmarshal(content, &catalog); err != nil {
			panic(fmt.Errorf("embedded Setup catalog: %w", err))
		}
		catalogs[language] = catalog
	}
	return catalogs
}

func setupText(key string) string {
	message, exists := setupMessages[displaylanguage.Current()][key]
	if !exists {
		panic("missing compiled Setup translation: " + key)
	}
	return message
}

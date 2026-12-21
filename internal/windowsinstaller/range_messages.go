package windowsinstaller

import (
	"embed"
	"errors"
	"strconv"
	"strings"

	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/displaylanguage"
)

type rangeMessages struct {
	Invalid, PrefixOutOfBounds, Reserved, LinkLocal, Metadata, Public, TooMany, Guidance, Unknown string
}

//go:embed range-messages.*.json
var rangeMessageFiles embed.FS

var rangeCatalog = displaylanguage.MustLoadCatalog[rangeMessages](rangeMessageFiles, "range-messages")

type requestedRangeError struct {
	message string
	cause   error
}

func (e *requestedRangeError) Error() string { return e.message }
func (e *requestedRangeError) Unwrap() error { return e.cause }

func localizeRequestedRangeError(cause error, messages rangeMessages) error {
	var rangeError *config.ScanRangeError
	if !errors.As(cause, &rangeError) {
		return &requestedRangeError{message: strings.ReplaceAll(messages.Unknown, "{detail}", cause.Error()), cause: cause}
	}
	detail := formatRangeDetail(rangeError, messages)
	return &requestedRangeError{message: strings.ReplaceAll(messages.Guidance, "{detail}", detail), cause: cause}
}

func formatRangeDetail(rangeError *config.ScanRangeError, messages rangeMessages) string {
	format := messages.Invalid
	switch rangeError.Kind {
	case config.ScanRangePrefixOutOfBounds:
		format = messages.PrefixOutOfBounds
	case config.ScanRangeReserved:
		format = messages.Reserved
	case config.ScanRangeLinkLocal:
		format = messages.LinkLocal
	case config.ScanRangeMetadata:
		format = messages.Metadata
	case config.ScanRangePublic:
		format = messages.Public
	case config.ScanRangeTooMany:
		format = messages.TooMany
	}
	return strings.NewReplacer(
		"{item}", rangeError.Item, "{quotedItem}", strconv.Quote(rangeError.Item),
		"{min}", strconv.Itoa(config.MinScanRangePrefix), "{max}", strconv.Itoa(config.MaxScanRangePrefix),
		"{limit}", strconv.Itoa(config.MaxScanRanges),
	).Replace(format)
}

package precheck

import (
	"embed"

	"github.com/PrinterMS/printerms-agent/internal/displaylanguage"
)

type Messages struct {
	Title            string
	Notice           string
	Generated        string
	Agent            string
	Ranges           string
	Probed           string
	Answered         string
	FullCount        string
	PartialCount     string
	MissingCount     string
	Address          string
	Model            string
	Counters         string
	Toner            string
	Errors           string
	Overall          string
	Full             string
	Partial          string
	Missing          string
	Empty            string
	Help             string
	IPPOnly          string
	SNMPFailed       string
	CounterBreakdown string
	CounterMono      string
	CounterTotal     string
	CounterMissing   string
	SupplyMissing    string
	TonerFull        string
	TonerPartial     string
	TonerAbsent      string
	AlertsMissing    string
	AlertsPartial    string
	AlertsFull       string
	Checking         string
	Finished         string
	HostLimit        string
	EmptyTargets     string
	InvalidRange     string
	TimedOut         string
}

//go:embed messages.*.json
var messageFiles embed.FS
var catalogs = displaylanguage.MustLoadCatalog[Messages](messageFiles, "messages")

func MessagesFor(language displaylanguage.Language) Messages {
	normalized, _ := displaylanguage.Parse(string(language))
	return catalogs[normalized]
}

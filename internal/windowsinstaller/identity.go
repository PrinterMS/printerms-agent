package windowsinstaller

import (
	"errors"
	"net/url"
	"strings"
)

// ADR-0124
type identityProvenance struct {
	Channel   string `json:"release_channel"`
	ServerURL string `json:"server_url"`
}

func newIdentityProvenance(channel, serverURL string) identityProvenance {
	return identityProvenance{
		Channel:   strings.ToLower(strings.TrimSpace(channel)),
		ServerURL: strings.TrimSpace(serverURL),
	}
}

// ADR-0658
func identityProvenanceFromConfig(channel, serverURL string) (identityProvenance, error) {
	trimmedChannel := strings.TrimSpace(channel)
	trimmedServerURL := strings.TrimSpace(serverURL)
	if channel != trimmedChannel || serverURL != trimmedServerURL {
		return identityProvenance{}, errors.New("device identity configuration provenance is not canonical")
	}
	if trimmedChannel == "" {
		switch trimmedServerURL {
		case "https://api.printerms.com":
			trimmedChannel = ReleaseChannelProduction
		case "https://api-staging.printerms.com":
			trimmedChannel = ReleaseChannelStaging
		default:
			return identityProvenance{}, errors.New("device identity configuration has no explicit channel and its API origin is not an exact trusted legacy origin")
		}
	}
	provenance := identityProvenance{Channel: trimmedChannel, ServerURL: trimmedServerURL}
	if err := provenance.validate(); err != nil {
		return identityProvenance{}, err
	}
	return provenance, nil
}

// ADR-0658
func (provenance identityProvenance) validate() error {
	if provenance != newIdentityProvenance(provenance.Channel, provenance.ServerURL) {
		return errors.New("device identity provenance is not canonical")
	}
	parsed, err := url.Parse(provenance.ServerURL)
	if err != nil || !parsed.IsAbs() || parsed.Hostname() == "" || parsed.User != nil || parsed.Opaque != "" || parsed.ForceQuery || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Path != "" {
		return errors.New("device identity provenance has an invalid PrinterMS API origin")
	}
	switch provenance.Channel {
	case ReleaseChannelProduction:
		if parsed.Scheme == "https" && strings.EqualFold(parsed.Host, "api.printerms.com") {
			return nil
		}
	case ReleaseChannelStaging:
		if parsed.Scheme == "https" && strings.EqualFold(parsed.Host, "api-staging.printerms.com") {
			return nil
		}
	case ReleaseChannelDevelopment:
		if parsed.Scheme == "http" && isLoopbackHost(parsed.Hostname()) {
			return nil
		}
	}
	return errors.New("device identity provenance is not a trusted PrinterMS channel and API origin pair")
}

func (provenance identityProvenance) matches(other identityProvenance) bool {
	return provenance.Channel == other.Channel && provenance.ServerURL == other.ServerURL
}

func (release ReleaseInfo) identityProvenance() identityProvenance {
	return newIdentityProvenance(release.Channel, release.ServerURL)
}

func isLoopbackHost(host string) bool {
	switch strings.ToLower(strings.TrimSpace(host)) {
	case "localhost", "127.0.0.1", "::1":
		return true
	default:
		return false
	}
}

package agentupdate

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
)

const (
	DetailDNS             = "dns"
	DetailConnect         = "connect"
	DetailTLS             = "tls"
	DetailProxy           = "proxy"
	DetailProxyAuth       = "proxy_auth"
	DetailHTTP403         = "http_403"
	DetailHTTP404         = "http_404"
	DetailHTTP5xx         = "http_5xx"
	DetailHTTPOther       = "http_other"
	DetailTimeout         = "timeout"
	DetailRedirectRefused = "redirect_refused"
	DetailSize            = "size"
	DetailSHA256          = "sha256"
	DetailDiskFull        = "disk_full"
	DetailAccessDenied    = "access_denied"
	DetailFileLocked      = "file_locked"
	DetailServiceStop     = "service_stop_timeout"
	DetailHelperMissing   = "helper_missing"
	DetailHelperTimeout   = "helper_timeout"
	DetailHelperRejected  = "helper_rejected"
	DetailSignature       = "signature"
	DetailOther           = "other"
)

var validFailureDetails = map[string]struct{}{
	DetailDNS: {}, DetailConnect: {}, DetailTLS: {}, DetailProxy: {}, DetailProxyAuth: {},
	DetailHTTP403: {}, DetailHTTP404: {}, DetailHTTP5xx: {}, DetailHTTPOther: {}, DetailTimeout: {},
	DetailRedirectRefused: {}, DetailSize: {}, DetailSHA256: {}, DetailDiskFull: {},
	DetailAccessDenied: {}, DetailFileLocked: {}, DetailServiceStop: {}, DetailHelperMissing: {},
	DetailHelperTimeout: {}, DetailHelperRejected: {}, DetailSignature: {}, DetailOther: {},
}

// ADR-0093
func ValidFailureDetail(detail string) bool {
	_, ok := validFailureDetails[detail]
	return ok
}

// ADR-0093
type DetailedError struct {
	Detail string
	Err    error
}

func (e *DetailedError) Error() string { return e.Err.Error() }
func (e *DetailedError) Unwrap() error { return e.Err }

func WithDetail(detail string, err error) error {
	if err == nil {
		return nil
	}
	return &DetailedError{Detail: detail, Err: err}
}

type HTTPStatusError struct{ StatusCode int }

func (e *HTTPStatusError) Error() string {
	return "download update artifact: unexpected HTTP status " + strconv.Itoa(e.StatusCode)
}

var (
	errRedirectRefused    = errors.New("update artifact redirect refused")
	errArtifactSize       = errors.New("update artifact size mismatch")
	errArtifactDigest     = errors.New("update artifact SHA-256 mismatch")
	errArtifactCompressed = errors.New("update artifact response was transparently decompressed")
)

func IsIntegrityError(err error) bool {
	return errors.Is(err, errArtifactSize) || errors.Is(err, errArtifactDigest) || errors.Is(err, errArtifactCompressed)
}

// ADR-0093
func FailureDetail(err error) string {
	if err == nil {
		return ""
	}
	var detailed *DetailedError
	if errors.As(err, &detailed) && ValidFailureDetail(detailed.Detail) {
		return detailed.Detail
	}
	var status *HTTPStatusError
	switch {
	case errors.Is(err, errArtifactDigest):
		return DetailSHA256
	case errors.Is(err, errArtifactSize):
		return DetailSize
	case errors.Is(err, errRedirectRefused):
		return DetailRedirectRefused
	case errors.As(err, &status):
		return httpStatusDetail(status.StatusCode)
	}
	if detail := networkDetail(err); detail != "" {
		return detail
	}
	return fileSystemDetail(err)
}

func httpStatusDetail(code int) string {
	switch {
	case code == 403:
		return DetailHTTP403
	case code == 404:
		return DetailHTTP404
	case code == 407:
		return DetailProxyAuth
	case code >= 500:
		return DetailHTTP5xx
	default:
		return DetailHTTPOther
	}
}

func networkDetail(err error) string {
	var dnsErr *net.DNSError
	var unknownAuthority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	var verification *tls.CertificateVerificationError
	var record tls.RecordHeaderError
	var opErr *net.OpError
	var netErr net.Error
	switch {
	case errors.As(err, &dnsErr):
		return DetailDNS
	case errors.As(err, &unknownAuthority), errors.As(err, &hostname), errors.As(err, &invalid),
		errors.As(err, &verification), errors.As(err, &record):
		return DetailTLS
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded),
		errors.As(err, &netErr) && netErr.Timeout():
		return DetailTimeout
	case strings.Contains(err.Error(), "Proxy Authentication Required"):
		return DetailProxyAuth
	case errors.As(err, &opErr) && opErr.Op == "proxyconnect":
		return DetailProxy
	case errors.As(err, &opErr), errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, syscall.ECONNRESET):
		return DetailConnect
	}
	return ""
}

func fileSystemDetail(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, syscall.ENOSPC):
		return DetailDiskFull
	case errors.Is(err, os.ErrPermission):
		return DetailAccessDenied
	default:
		if detail := platformFileDetail(err); detail != "" {
			return detail
		}
		return DetailOther
	}
}

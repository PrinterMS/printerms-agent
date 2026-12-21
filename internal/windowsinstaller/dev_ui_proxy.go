//go:build setupdev

package windowsinstaller

import (
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
)

// ADR-0123
func newDevUIProxy(rawURL string) (http.Handler, error) {
	target, err := url.Parse(rawURL)
	if err != nil || target.Scheme != "http" || target.Hostname() == "" || target.User != nil ||
		(target.Path != "" && target.Path != "/") || target.RawQuery != "" || target.Fragment != "" {
		return nil, fmt.Errorf("setup dev UI address %q must be http://host:port", rawURL)
	}
	target.Path = ""
	return &httputil.ReverseProxy{
		Rewrite: func(request *httputil.ProxyRequest) {
			request.SetURL(target)
			request.Out.Host = target.Host
		},
	}, nil
}

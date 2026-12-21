package discovery

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

const (
	wsdPort                 = 3702
	wsdQueryTimeout         = 3 * time.Second
	wsdReadPollInterval     = 100 * time.Millisecond
	maxWSDCandidates        = 1024
	maxWSDQuerySockets      = 16
	maxWSDDatagramBytes     = 64 << 10
	maxWSDDatagramsPerQuery = 256
	maxWSDXMLDepth          = 32
	maxWSDXMLTokens         = 4096
	maxWSDXMLTextBytes      = 32 << 10
	soap12Namespace         = "http://www.w3.org/2003/05/soap-envelope"
)

var (
	wsdIPv4Multicast = netip.MustParseAddr("239.255.255.250")
	wsdIPv6Multicast = netip.MustParseAddr("ff02::c")
	wsdDialects      = []wsdDialect{
		{
			discoveryNamespace:  "http://schemas.xmlsoap.org/ws/2005/04/discovery",
			addressingNamespace: "http://schemas.xmlsoap.org/ws/2004/08/addressing",
			to:                  "urn:schemas-xmlsoap-org:ws:2005:04:discovery",
		},
		{
			discoveryNamespace:  "http://docs.oasis-open.org/ws-dd/ns/discovery/2009/01",
			addressingNamespace: "http://www.w3.org/2005/08/addressing",
			to:                  "urn:docs-oasis-open-org:ws-dd:ns:discovery:2009:01",
		},
	}
)

type AddressBrowser interface {
	Browse(context.Context, []string, int) ([]string, error)
}

type wsdDialect struct {
	discoveryNamespace  string
	addressingNamespace string
	to                  string
}

func (dialect wsdDialect) action(name string) string {
	return dialect.discoveryNamespace + "/" + name
}

type wsdProbe struct {
	dialect   wsdDialect
	messageID string
	payload   []byte
}

type wsdDatagram struct {
	payload []byte
	source  netip.Addr
}

type wsdQueryFunc func(context.Context, *net.Interface, netip.Addr, []wsdProbe) ([]wsdDatagram, error)
type wsdAddressSelector func(*net.Interface, []netip.Prefix) ([]netip.Addr, error)

// ADR-0101
type WSDiscoveryBrowser struct {
	query      wsdQueryFunc
	interfaces multicastInterfaceSelector
	addresses  wsdAddressSelector
}

func NewWSDiscoveryBrowser() *WSDiscoveryBrowser {
	return &WSDiscoveryBrowser{
		query: queryWSD, interfaces: eligibleMulticastInterfaces, addresses: scopedInterfaceAddresses,
	}
}

func (browser *WSDiscoveryBrowser) Browse(
	ctx context.Context,
	scope []string,
	limit int,
) ([]string, error) {
	prefixes, err := prefixesForScope(scope)
	if err != nil {
		return nil, errors.New("WS-Discovery scope contains an invalid IP address or CIDR")
	}
	if len(prefixes) == 0 {
		return nil, nil
	}
	if limit <= 0 || limit > maxWSDCandidates {
		limit = maxWSDCandidates
	}
	interfaces, err := browser.interfaces(prefixes)
	if err != nil {
		return nil, err
	}

	candidates := make(map[string]struct{})
	var queryErrors []error
	queries := 0
	for _, iface := range interfaces {
		localAddresses, addressErr := browser.addresses(iface, prefixes)
		if addressErr != nil {
			queryErrors = append(queryErrors, addressErr)
			continue
		}
		for _, localAddress := range localAddresses {
			if ctx.Err() != nil {
				return sortedAddresses(candidates), ctx.Err()
			}
			if len(candidates) >= limit {
				return sortedAddresses(candidates), errors.Join(queryErrors...)
			}
			if queries >= maxWSDQuerySockets {
				queryErrors = append(queryErrors, fmt.Errorf("WS-Discovery interface/address limit %d reached", maxWSDQuerySockets))
				return sortedAddresses(candidates), errors.Join(queryErrors...)
			}
			queries++
			probes, probeErr := newWSDProbes()
			if probeErr != nil {
				return sortedAddresses(candidates), probeErr
			}
			datagrams, queryErr := browser.query(ctx, iface, localAddress, probes)
			if queryErr != nil && ctx.Err() == nil {
				queryErrors = append(queryErrors, queryErr)
			}
			for _, datagram := range datagrams {
				for _, probe := range probes {
					xaddrs, parseErr := parseWSDProbeMatches(datagram.payload, probe)
					if parseErr != nil {
						continue
					}
					if candidate := validatedWSDSource(xaddrs, datagram.source, prefixes); candidate != "" {
						candidates[candidate] = struct{}{}
					}
					break
				}
				if len(candidates) >= limit {
					break
				}
			}
		}
	}
	if ctx.Err() != nil {
		return sortedAddresses(candidates), ctx.Err()
	}
	return sortedAddresses(candidates), errors.Join(queryErrors...)
}

func newWSDProbes() ([]wsdProbe, error) {
	probes := make([]wsdProbe, 0, len(wsdDialects))
	for _, dialect := range wsdDialects {
		messageID, err := randomWSDMessageID()
		if err != nil {
			return nil, fmt.Errorf("create WS-Discovery message id: %w", err)
		}
		payload := fmt.Appendf(nil, `<?xml version="1.0" encoding="UTF-8"?>`+
			`<s:Envelope xmlns:s="%s" xmlns:a="%s" xmlns:d="%s">`+
			`<s:Header><a:Action s:mustUnderstand="true">%s</a:Action>`+
			`<a:MessageID>%s</a:MessageID><a:To s:mustUnderstand="true">%s</a:To></s:Header>`+
			`<s:Body><d:Probe/></s:Body></s:Envelope>`,
			soap12Namespace, dialect.addressingNamespace, dialect.discoveryNamespace,
			dialect.action("Probe"), messageID, dialect.to)
		probes = append(probes, wsdProbe{dialect: dialect, messageID: messageID, payload: payload})
	}
	return probes, nil
}

func randomWSDMessageID() (string, error) {
	var raw [16]byte
	if _, err := cryptorand.Read(raw[:]); err != nil {
		return "", err
	}
	raw[6] = (raw[6] & 0x0f) | 0x40
	raw[8] = (raw[8] & 0x3f) | 0x80
	encoded := hex.EncodeToString(raw[:])
	return "urn:uuid:" + encoded[0:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" +
		encoded[16:20] + "-" + encoded[20:32], nil
}

func scopedInterfaceAddresses(iface *net.Interface, prefixes []netip.Prefix) ([]netip.Addr, error) {
	if iface == nil {
		return nil, errors.New("WS-Discovery interface is nil")
	}
	addresses, err := iface.Addrs()
	if err != nil {
		return nil, fmt.Errorf("read addresses for interface %s: %w", iface.Name, err)
	}
	unique := make(map[string]netip.Addr)
	for _, address := range addresses {
		parsed, ok := interfaceAddress(address)
		if !ok {
			continue
		}
		if parsed.Is6() && parsed.IsLinkLocalUnicast() {
			parsed = parsed.WithZone(iface.Name)
		}
		if candidateAddressAllowed(parsed, prefixes) {
			unique[parsed.String()] = parsed
		}
	}
	result := make([]netip.Addr, 0, len(unique))
	for _, key := range slices.Sorted(maps.Keys(unique)) {
		result = append(result, unique[key])
	}
	return result, nil
}

func queryWSD(
	ctx context.Context,
	iface *net.Interface,
	localAddress netip.Addr,
	probes []wsdProbe,
) ([]wsdDatagram, error) {
	if iface == nil || len(probes) == 0 {
		return nil, nil
	}
	network := "udp6"
	destination := &net.UDPAddr{IP: net.IP(wsdIPv6Multicast.AsSlice()), Port: wsdPort, Zone: iface.Name}
	if localAddress.Is4() {
		network = "udp4"
		destination = &net.UDPAddr{IP: net.IP(wsdIPv4Multicast.AsSlice()), Port: wsdPort}
	}
	local := &net.UDPAddr{IP: net.IP(localAddress.AsSlice()), Zone: localAddress.Zone()}
	conn, err := net.ListenUDP(network, local)
	if err != nil {
		return nil, fmt.Errorf("open WS-Discovery socket on %s: %w", iface.Name, err)
	}
	defer func() { _ = conn.Close() }()
	if localAddress.Is4() {
		packet := ipv4.NewPacketConn(conn)
		if err := packet.SetMulticastInterface(iface); err != nil {
			return nil, fmt.Errorf("select WS-Discovery IPv4 interface %s: %w", iface.Name, err)
		}
		if err := packet.SetMulticastTTL(1); err != nil {
			return nil, fmt.Errorf("set WS-Discovery IPv4 TTL: %w", err)
		}
		_ = packet.SetMulticastLoopback(false)
	} else {
		packet := ipv6.NewPacketConn(conn)
		if err := packet.SetMulticastInterface(iface); err != nil {
			return nil, fmt.Errorf("select WS-Discovery IPv6 interface %s: %w", iface.Name, err)
		}
		if err := packet.SetMulticastHopLimit(1); err != nil {
			return nil, fmt.Errorf("set WS-Discovery IPv6 hop limit: %w", err)
		}
		_ = packet.SetMulticastLoopback(false)
	}

	started := time.Now()
	deadline := started.Add(wsdQueryTimeout)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	firstDelay := randomWSDDuration(50*time.Millisecond, 250*time.Millisecond)
	secondDelay := randomWSDDuration(150*time.Millisecond, 500*time.Millisecond)
	sendAt := []time.Time{started, started.Add(firstDelay), started.Add(firstDelay + secondDelay)}
	sendIndex := 0
	buffer := make([]byte, maxWSDDatagramBytes)
	datagrams := make([]wsdDatagram, 0, 16)

	for time.Now().Before(deadline) {
		if err := ctx.Err(); err != nil {
			return datagrams, err
		}
		now := time.Now()
		for sendIndex < len(sendAt) && !now.Before(sendAt[sendIndex]) {
			for _, probe := range probes {
				if _, err := conn.WriteToUDP(probe.payload, destination); err != nil {
					return datagrams, fmt.Errorf("send WS-Discovery probe on %s: %w", iface.Name, err)
				}
			}
			sendIndex++
		}

		readDeadline := now.Add(wsdReadPollInterval)
		if sendIndex < len(sendAt) && sendAt[sendIndex].Before(readDeadline) {
			readDeadline = sendAt[sendIndex]
		}
		if deadline.Before(readDeadline) {
			readDeadline = deadline
		}
		if err := conn.SetReadDeadline(readDeadline); err != nil {
			return datagrams, err
		}
		n, remote, readErr := conn.ReadFromUDP(buffer)
		if readErr != nil {
			var netErr net.Error
			if errors.As(readErr, &netErr) && netErr.Timeout() {
				continue
			}
			return datagrams, fmt.Errorf("read WS-Discovery reply on %s: %w", iface.Name, readErr)
		}
		if n <= 0 || n >= len(buffer) || len(datagrams) >= maxWSDDatagramsPerQuery {
			continue
		}
		source, valid := netip.AddrFromSlice(remote.IP)
		if !valid {
			continue
		}
		source = source.Unmap()
		if source.Is6() && source.IsLinkLocalUnicast() {
			zone := remote.Zone
			if zone == "" {
				zone = iface.Name
			}
			source = source.WithZone(zone)
		}
		datagrams = append(datagrams, wsdDatagram{
			payload: append([]byte(nil), buffer[:n]...), source: source,
		})
	}
	return datagrams, nil
}

func randomWSDDuration(minimum, maximum time.Duration) time.Duration {
	if maximum <= minimum {
		return minimum
	}
	var raw [8]byte
	if _, err := cryptorand.Read(raw[:]); err != nil {
		return minimum
	}
	span := uint64(maximum - minimum)
	return minimum + time.Duration(binary.BigEndian.Uint64(raw[:])%(span+1))
}

type wsdCapture uint8

const (
	wsdCaptureNone wsdCapture = iota
	wsdCaptureAction
	wsdCaptureRelatesTo
	wsdCaptureXAddrs
)

type wsdProbeMatchParser struct {
	probe                                            wsdProbe
	depth, tokens, textBytes                         int
	rootSeen, headerSeen, bodySeen, matchesSeen      bool
	headerDepth, bodyDepth, matchesDepth, matchDepth int
	action, relatesTo                                string
	xaddrs                                           []string
	capture                                          wsdCapture
	captureDepth                                     int
	captured                                         strings.Builder
}

func parseWSDProbeMatches(payload []byte, probe wsdProbe) ([]string, error) {
	if len(payload) == 0 || len(payload) > maxWSDDatagramBytes {
		return nil, errors.New("WS-Discovery datagram size is invalid")
	}
	decoder := xml.NewDecoder(bytes.NewReader(payload))
	parser := &wsdProbeMatchParser{probe: probe, xaddrs: make([]string, 0, 2)}
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, errors.New("malformed WS-Discovery XML")
		}
		if err := parser.token(token); err != nil {
			return nil, err
		}
	}
	return parser.result()
}

func (p *wsdProbeMatchParser) token(token xml.Token) error {
	p.tokens++
	if p.tokens > maxWSDXMLTokens {
		return errors.New("WS-Discovery XML token limit exceeded")
	}
	switch value := token.(type) {
	case xml.StartElement:
		return p.start(value)
	case xml.CharData:
		p.textBytes += len(value)
		if p.textBytes > maxWSDXMLTextBytes {
			return errors.New("WS-Discovery XML text limit exceeded")
		}
		if p.capture != wsdCaptureNone {
			_, _ = p.captured.Write(value)
		}
	case xml.EndElement:
		return p.end()
	case xml.ProcInst:
		if value.Target != "xml" || p.rootSeen || p.depth != 0 || p.tokens != 1 {
			return errors.New("WS-Discovery XML processing instruction is forbidden")
		}
	case xml.Directive:
		return errors.New("WS-Discovery XML directives are forbidden")
	}
	return nil
}

func (p *wsdProbeMatchParser) start(value xml.StartElement) error {
	p.depth++
	if p.depth > maxWSDXMLDepth || (p.capture != wsdCaptureNone && p.depth > p.captureDepth) {
		return errors.New("WS-Discovery XML structure is invalid")
	}
	if p.depth == 1 {
		if value.Name.Space != soap12Namespace || value.Name.Local != "Envelope" {
			return errors.New("WS-Discovery response is not SOAP 1.2")
		}
		p.rootSeen = true
	}
	if value.Name.Space == soap12Namespace && p.depth == 2 {
		return p.startEnvelopeChild(value.Name.Local)
	}
	switch value.Name.Space {
	case p.probe.dialect.discoveryNamespace:
		return p.startDiscoveryElement(value.Name.Local)
	case p.probe.dialect.addressingNamespace:
		return p.startAddressingElement(value.Name.Local)
	}
	return nil
}

func (p *wsdProbeMatchParser) startEnvelopeChild(local string) error {
	switch local {
	case "Header":
		if p.headerSeen || p.bodySeen {
			return errors.New("duplicate or misplaced SOAP header")
		}
		p.headerSeen = true
		p.headerDepth = p.depth
	case "Body":
		if p.bodySeen {
			return errors.New("duplicate SOAP body")
		}
		p.bodySeen = true
		p.bodyDepth = p.depth
	}
	return nil
}

func (p *wsdProbeMatchParser) startDiscoveryElement(local string) error {
	switch {
	case local == "ProbeMatches" && p.depth == p.bodyDepth+1:
		if p.matchesSeen {
			return errors.New("duplicate WS-Discovery ProbeMatches")
		}
		p.matchesSeen = true
		p.matchesDepth = p.depth
	case local == "ProbeMatch" && p.depth == p.matchesDepth+1:
		p.matchDepth = p.depth
	case local == "XAddrs" && p.depth == p.matchDepth+1:
		if p.capture != wsdCaptureNone {
			return errors.New("nested WS-Discovery value")
		}
		p.beginCapture(wsdCaptureXAddrs)
	}
	return nil
}

func (p *wsdProbeMatchParser) startAddressingElement(local string) error {
	if p.depth != p.headerDepth+1 {
		return nil
	}
	switch local {
	case "Action":
		if p.action != "" || p.capture != wsdCaptureNone {
			return errors.New("duplicate WS-Discovery action")
		}
		p.beginCapture(wsdCaptureAction)
	case "RelatesTo":
		if p.relatesTo != "" || p.capture != wsdCaptureNone {
			return errors.New("duplicate WS-Discovery relation")
		}
		p.beginCapture(wsdCaptureRelatesTo)
	}
	return nil
}

func (p *wsdProbeMatchParser) beginCapture(kind wsdCapture) {
	p.capture, p.captureDepth = kind, p.depth
	p.captured.Reset()
}

func (p *wsdProbeMatchParser) end() error {
	if p.capture != wsdCaptureNone && p.depth == p.captureDepth {
		value := strings.TrimSpace(p.captured.String())
		switch p.capture {
		case wsdCaptureAction:
			p.action = value
		case wsdCaptureRelatesTo:
			p.relatesTo = value
		case wsdCaptureXAddrs:
			p.xaddrs = append(p.xaddrs, strings.Fields(value)...)
		}
		p.capture, p.captureDepth = wsdCaptureNone, 0
		p.captured.Reset()
	}
	if p.depth == p.matchesDepth {
		p.matchesDepth = 0
	}
	if p.depth == p.matchDepth {
		p.matchDepth = 0
	}
	if p.depth == p.headerDepth {
		p.headerDepth = 0
	}
	if p.depth == p.bodyDepth {
		p.bodyDepth = 0
	}
	p.depth--
	if p.depth < 0 {
		return errors.New("WS-Discovery XML depth is invalid")
	}
	return nil
}

func (p *wsdProbeMatchParser) result() ([]string, error) {
	if !p.rootSeen || !p.headerSeen || !p.bodySeen || !p.matchesSeen || p.depth != 0 ||
		!p.answers(p.probe) || len(p.xaddrs) == 0 {
		return nil, errors.New("WS-Discovery response does not match the probe")
	}
	return p.xaddrs, nil
}

func (p *wsdProbeMatchParser) answers(probe wsdProbe) bool {
	return p.action == probe.dialect.action("ProbeMatches") && p.relatesTo == probe.messageID
}

func validatedWSDSource(xaddrs []string, source netip.Addr, prefixes []netip.Prefix) string {
	if !candidateAddressAllowed(source, prefixes) {
		return ""
	}
	unscopedSource := source.WithZone("").Unmap()
	for _, raw := range xaddrs {
		parsed, err := url.Parse(raw)
		if err != nil || parsed.Opaque != "" || parsed.Host == "" || parsed.User != nil ||
			parsed.RawQuery != "" || parsed.Fragment != "" ||
			(parsed.Scheme != "http" && parsed.Scheme != "https") {
			continue
		}
		host := strings.ReplaceAll(parsed.Hostname(), "%25", "%")
		if percent := strings.LastIndexByte(host, '%'); percent >= 0 {
			host = host[:percent]
		}
		address, parseErr := netip.ParseAddr(host)
		if parseErr != nil || address.Unmap() != unscopedSource {
			continue
		}
		if port := parsed.Port(); port != "" {
			value, portErr := strconv.Atoi(port)
			if portErr != nil || value < 1 || value > 65535 {
				continue
			}
		}
		return source.String()
	}
	return ""
}

func sortedAddresses(addresses map[string]struct{}) []string {
	result := make([]string, 0, len(addresses))
	for address := range addresses {
		result = append(result, address)
	}
	slices.Sort(result)
	return result
}

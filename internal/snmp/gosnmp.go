package snmp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gosnmp/gosnmp"
)

type Version string

const (
	V1  Version = "v1"
	V2c Version = "v2c"
	V3  Version = "v3"
)

func versionRank(v Version) int {
	switch v {
	case V1:
		return 1
	case V2c:
		return 2
	case V3:
		return 3
	default:
		return 0
	}
}

func (floor Version) Permits(v Version) bool {
	if floor == "" {
		floor = V1
	}
	return versionRank(v) > 0 && versionRank(v) >= versionRank(floor)
}

// ADR-0090
type V3Credentials struct {
	Username       string `json:"username"`
	ContextName    string `json:"context_name,omitempty"`
	AuthProtocol   string `json:"auth_protocol"`
	AuthPassphrase string `json:"auth_passphrase"`
	PrivProtocol   string `json:"priv_protocol"`
	PrivPassphrase string `json:"priv_passphrase"`
}

type Config struct {
	Context        context.Context
	Host           string
	Port           uint16
	Version        Version
	Community      string
	V3             *V3Credentials
	Timeout        time.Duration
	Retries        int
	MaxRepetitions uint32
	// ADR-0116
	RequestPause time.Duration
}

// ADR-0116
const maxWalkRows = 4096

// ADR-0116
type GoSNMPSession struct {
	client           *gosnmp.GoSNMP
	requestPause     time.Duration
	version          Version
	closed           bool
	stopCancellation func() bool
	answered         bool
	suspect          bool
	silentErr        error
}

var ErrNoResponse = errors.New("SNMP agent did not answer")

// ADR-0116
func (s *GoSNMPSession) track(universal bool, req func() (*gosnmp.SnmpPacket, error)) (*gosnmp.SnmpPacket, error) {
	pkt, err := s.trackAnswer(req)
	if s.silentErr != nil || !s.timedOutUnanswered(err) {
		return pkt, err
	}
	if universal {
		return nil, s.markSilent(err)
	}
	s.suspect = true
	return pkt, err
}

// ADR-0116
func (s *GoSNMPSession) trackAnswer(req func() (*gosnmp.SnmpPacket, error)) (*gosnmp.SnmpPacket, error) {
	if s.silentErr != nil {
		return nil, s.silentErr
	}
	if err := s.confirmIfSuspect(); err != nil {
		return nil, err
	}
	return s.send(req)
}

// ADR-0116
func (s *GoSNMPSession) confirmIfSuspect() error {
	if !s.suspect {
		return nil
	}
	if err := s.contextErr(); err != nil {
		return err
	}
	_, err := s.send(func() (*gosnmp.SnmpPacket, error) { return s.client.Get([]string{OIDSysUpTime}) })
	if s.timedOutUnanswered(err) {
		return s.markSilent(err)
	}
	return s.contextErr()
}

// ADR-0116
func (s *GoSNMPSession) send(req func() (*gosnmp.SnmpPacket, error)) (*gosnmp.SnmpPacket, error) {
	pkt, err := req()
	if pkt != nil && err == nil {
		s.answered, s.suspect = true, false
	}
	return pkt, err
}

func (s *GoSNMPSession) markSilent(cause error) error {
	s.silentErr = fmt.Errorf("%w: %v", ErrNoResponse, cause)
	return s.silentErr
}

func (s *GoSNMPSession) timedOutUnanswered(err error) bool {
	return err != nil && !s.answered && isTimeout(err) && s.contextErr() == nil
}

func (s *GoSNMPSession) get(oids []string) (*gosnmp.SnmpPacket, error) {
	universal := false
	if len(oids) == 1 {
		oid := strings.TrimPrefix(oids[0], ".")
		universal = oid == OIDSysObjectID || oid == OIDSysUpTime
	}
	return s.track(universal, func() (*gosnmp.SnmpPacket, error) { return s.client.Get(oids) })
}

func isTimeout(err error) bool {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	return errors.Is(err, ErrNoResponse) || strings.Contains(err.Error(), "request timeout")
}

func (s *GoSNMPSession) contextErr() error {
	if s.client == nil || s.client.Context == nil {
		return nil
	}
	return s.client.Context.Err()
}

// ADR-0116
func Dial(cfg Config) (*GoSNMPSession, error) {
	client := &gosnmp.GoSNMP{
		Context:            cfg.Context,
		Target:             cfg.Host,
		Port:               orUint16(cfg.Port, 161),
		Timeout:            orDuration(cfg.Timeout, 2*time.Second),
		Retries:            cfg.Retries,
		MaxRepetitions:     orUint32(cfg.MaxRepetitions, 15),
		ExponentialTimeout: false,
	}
	switch cfg.Version {
	case V1:
		client.Version = gosnmp.Version1
		client.Community = orString(cfg.Community, "public")
	case V3:
		client.Version = gosnmp.Version3
		if err := configureV3(client, cfg.V3); err != nil {
			return nil, err
		}
	default:
		client.Version = gosnmp.Version2c
		client.Community = orString(cfg.Community, "public")
	}
	if err := client.Connect(); err != nil {
		return nil, fmt.Errorf("snmp connect %s: %w", cfg.Host, err)
	}
	session := &GoSNMPSession{client: client, version: cfg.Version, requestPause: cfg.RequestPause}
	if cfg.Context != nil {
		conn := client.Conn
		session.stopCancellation = context.AfterFunc(cfg.Context, func() { _ = conn.Close() })
	}
	return session, nil
}

// ADR-0116
func (s *GoSNMPSession) Get(oids []string) ([]PDU, error) {
	if s.silentErr != nil {
		return nil, s.requestError(s.silentErr)
	}
	if s.version == V1 && len(oids) > 1 {
		return s.getIndividually(oids)
	}
	pkt, err := s.get(oids)
	if err != nil {
		return nil, s.requestError(err)
	}
	return convertGetResponse(pkt, s.version == V1)
}

// ADR-0116
func (s *GoSNMPSession) getIndividually(oids []string) ([]PDU, error) {
	var out []PDU
	for _, oid := range oids {
		pkt, err := s.get([]string{oid})
		if err != nil {
			return nil, s.requestError(err)
		}
		pdus, err := convertGetResponse(pkt, true)
		if err != nil {
			return nil, err
		}
		out = append(out, pdus...)
	}
	return out, nil
}

func convertGetResponse(pkt *gosnmp.SnmpPacket, allowNoSuchName bool) ([]PDU, error) {
	if pkt == nil {
		return nil, errors.New("snmp GET returned no response packet")
	}
	if pkt.Error == gosnmp.NoSuchName && allowNoSuchName {
		return nil, nil
	}
	if pkt.Error != gosnmp.NoError {
		return nil, fmt.Errorf("snmp GET response error %v at index %d", pkt.Error, pkt.ErrorIndex)
	}
	return convertPDUs(pkt.Variables), nil
}

func (s *GoSNMPSession) Walk(root string) ([]PDU, error) {
	if s.silentErr != nil {
		return nil, s.requestError(s.silentErr)
	}
	transport := walkTransport{
		getBulk: func(oid string, maxRepetitions uint32) (*gosnmp.SnmpPacket, error) {
			return s.trackAnswer(func() (*gosnmp.SnmpPacket, error) {
				return s.client.GetBulk([]string{oid}, 0, maxRepetitions)
			})
		},
		getNext: func(oid string) (*gosnmp.SnmpPacket, error) {
			return s.track(false, func() (*gosnmp.SnmpPacket, error) { return s.client.GetNext([]string{oid}) })
		},
		get: func(oid string) (*gosnmp.SnmpPacket, error) {
			return s.get([]string{oid})
		},
	}
	if s.requestPause > 0 {
		transport = pacedTransport(s.client.Context, transport, s.requestPause)
	}
	vars, err := walkSubtree(transport, root, s.version != V1, s.client.MaxRepetitions)
	if err != nil && !errors.Is(err, ErrWalkLimit) {
		return nil, s.requestError(err)
	}
	return convertPDUs(vars), err
}

// ADR-0116
func (s *GoSNMPSession) Close() error {
	if s.stopCancellation != nil {
		s.stopCancellation()
	}
	if s.closed || s.client == nil || s.client.Conn == nil {
		return nil
	}
	s.closed = true
	err := s.client.Conn.Close()
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

func (s *GoSNMPSession) requestError(err error) error {
	if ctxErr := s.contextErr(); ctxErr != nil {
		return ctxErr
	}
	return err
}

// ADR-0090
func convertPDUs(vars []gosnmp.SnmpPDU) []PDU {
	out := make([]PDU, 0, len(vars))
	for _, v := range vars {
		switch v.Type {
		case gosnmp.NoSuchObject, gosnmp.NoSuchInstance, gosnmp.EndOfMibView, gosnmp.Null:
			continue
		case gosnmp.OctetString:
			detached, _ := detachPDU(v)
			b, _ := detached.Value.([]byte)
			out = append(out, PDU{OID: v.Name, Bytes: b})
		case gosnmp.ObjectIdentifier:
			str, _ := v.Value.(string)
			out = append(out, PDU{OID: v.Name, Bytes: []byte(str), IsOID: true})
		default:
			if bi := gosnmp.ToBigInt(v.Value); bi != nil && bi.IsInt64() {
				out = append(out, PDU{OID: v.Name, Int: bi.Int64(), IsInt: true})
			}
		}
	}
	return out
}

func configureV3(client *gosnmp.GoSNMP, creds *V3Credentials) error {
	if err := ValidateV3Credentials(creds); err != nil {
		return err
	}
	client.SecurityModel = gosnmp.UserSecurityModel
	client.ContextName = creds.ContextName
	usm := &gosnmp.UsmSecurityParameters{UserName: creds.Username}

	switch {
	case creds.AuthPassphrase == "":
		client.MsgFlags = gosnmp.NoAuthNoPriv
		usm.AuthenticationProtocol = gosnmp.NoAuth
		usm.PrivacyProtocol = gosnmp.NoPriv
	case creds.PrivPassphrase == "":
		client.MsgFlags = gosnmp.AuthNoPriv
		usm.AuthenticationProtocol, _ = parseAuthProtocol(creds.AuthProtocol)
		usm.AuthenticationPassphrase = creds.AuthPassphrase
		usm.PrivacyProtocol = gosnmp.NoPriv
	default:
		client.MsgFlags = gosnmp.AuthPriv
		usm.AuthenticationProtocol, _ = parseAuthProtocol(creds.AuthProtocol)
		usm.AuthenticationPassphrase = creds.AuthPassphrase
		usm.PrivacyProtocol, _ = parsePrivProtocol(creds.PrivProtocol)
		usm.PrivacyPassphrase = creds.PrivPassphrase
	}
	client.SecurityParameters = usm
	return nil
}

// ADR-0090
func ValidateV3Credentials(creds *V3Credentials) error {
	if creds == nil {
		return errors.New("snmp v3 credentials are missing")
	}
	if err := validateV3Text("username", creds.Username, false); err != nil {
		return err
	}
	if err := validateV3Text("context_name", creds.ContextName, true); err != nil {
		return err
	}
	if creds.AuthPassphrase == "" {
		if strings.TrimSpace(creds.AuthProtocol) != "" || creds.PrivPassphrase != "" || strings.TrimSpace(creds.PrivProtocol) != "" {
			return errors.New("snmp v3 authentication/privacy settings require auth_passphrase")
		}
		return nil
	}
	if len(creds.AuthPassphrase) < 8 {
		return errors.New("snmp v3 auth_passphrase must contain at least 8 bytes")
	}
	if _, err := parseAuthProtocol(creds.AuthProtocol); err != nil {
		return err
	}
	if creds.PrivPassphrase == "" {
		if strings.TrimSpace(creds.PrivProtocol) != "" {
			return errors.New("snmp v3 priv_protocol requires priv_passphrase")
		}
		return nil
	}
	if len(creds.PrivPassphrase) < 8 {
		return errors.New("snmp v3 priv_passphrase must contain at least 8 bytes")
	}
	_, err := parsePrivProtocol(creds.PrivProtocol)
	return err
}

// ADR-0090
func IsWeakV3(creds *V3Credentials) bool {
	if creds == nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(creds.AuthProtocol), "MD5") ||
		strings.EqualFold(strings.TrimSpace(creds.PrivProtocol), "DES")
}

func validateV3Text(field, value string, allowEmpty bool) error {
	if !utf8.ValidString(value) || strings.TrimSpace(value) != value {
		return fmt.Errorf("snmp v3 %s must be valid UTF-8 without surrounding whitespace", field)
	}
	if value == "" && !allowEmpty {
		return fmt.Errorf("snmp v3 %s is required", field)
	}
	if len(value) > 32 {
		return fmt.Errorf("snmp v3 %s exceeds 32 bytes", field)
	}
	if strings.IndexFunc(value, unicode.IsControl) >= 0 {
		return fmt.Errorf("snmp v3 %s contains control characters", field)
	}
	return nil
}

func parseAuthProtocol(name string) (gosnmp.SnmpV3AuthProtocol, error) {
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "MD5":
		return gosnmp.MD5, nil
	case "SHA":
		return gosnmp.SHA, nil
	case "SHA224":
		return gosnmp.SHA224, nil
	case "SHA256":
		return gosnmp.SHA256, nil
	case "SHA384":
		return gosnmp.SHA384, nil
	case "SHA512":
		return gosnmp.SHA512, nil
	default:
		return gosnmp.NoAuth, fmt.Errorf("snmp v3 auth_protocol %q is unsupported", name)
	}
}

func parsePrivProtocol(name string) (gosnmp.SnmpV3PrivProtocol, error) {
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "DES":
		return gosnmp.DES, nil
	case "AES", "AES128":
		return gosnmp.AES, nil
	case "AES192":
		return gosnmp.AES192, nil
	case "AES256":
		return gosnmp.AES256, nil
	default:
		return gosnmp.NoPriv, fmt.Errorf("snmp v3 priv_protocol %q is unsupported", name)
	}
}

func orUint16(v, def uint16) uint16 {
	if v == 0 {
		return def
	}
	return v
}

func orUint32(v, def uint32) uint32 {
	if v == 0 {
		return def
	}
	return v
}

func orDuration(v, def time.Duration) time.Duration {
	if v <= 0 {
		return def
	}
	return v
}

func orString(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}

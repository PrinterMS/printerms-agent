package snmp

import (
	"strings"
	"testing"

	"github.com/gosnmp/gosnmp"
)

func TestConfigureV3PreservesExplicitSecurityAndContext(t *testing.T) {
	client := &gosnmp.GoSNMP{}
	credentials := &V3Credentials{
		Username:       "monitor",
		ContextName:    "MFP",
		AuthProtocol:   "SHA256",
		AuthPassphrase: "authsecret",
		PrivProtocol:   "AES256",
		PrivPassphrase: "privsecret",
	}

	if err := configureV3(client, credentials); err != nil {
		t.Fatalf("configureV3() error = %v", err)
	}
	if client.MsgFlags != gosnmp.AuthPriv || client.ContextName != "MFP" {
		t.Fatalf("configureV3() flags/context = %v/%q, want authPriv/MFP", client.MsgFlags, client.ContextName)
	}
	security, ok := client.SecurityParameters.(*gosnmp.UsmSecurityParameters)
	if !ok {
		t.Fatalf("security parameters type = %T", client.SecurityParameters)
	}
	if security.AuthenticationProtocol != gosnmp.SHA256 || security.PrivacyProtocol != gosnmp.AES256 {
		t.Fatalf("security protocols = %v/%v, want SHA256/AES256", security.AuthenticationProtocol, security.PrivacyProtocol)
	}
}

func TestValidateV3CredentialsRejectsSilentDowngrades(t *testing.T) {
	tests := []struct {
		name        string
		credentials *V3Credentials
		wantError   string
	}{
		{name: "missing credentials", wantError: "credentials are missing"},
		{name: "missing username", credentials: &V3Credentials{}, wantError: "username is required"},
		{name: "privacy without authentication", credentials: &V3Credentials{
			Username: "monitor", PrivProtocol: "AES", PrivPassphrase: "privsecret",
		}, wantError: "require auth_passphrase"},
		{name: "authentication protocol omitted", credentials: &V3Credentials{
			Username: "monitor", AuthPassphrase: "authsecret",
		}, wantError: "auth_protocol"},
		{name: "unknown authentication protocol", credentials: &V3Credentials{
			Username: "monitor", AuthProtocol: "SHA3", AuthPassphrase: "authsecret",
		}, wantError: "unsupported"},
		{name: "privacy protocol without secret", credentials: &V3Credentials{
			Username: "monitor", AuthProtocol: "SHA256", AuthPassphrase: "authsecret", PrivProtocol: "AES",
		}, wantError: "requires priv_passphrase"},
		{name: "unknown privacy protocol", credentials: &V3Credentials{
			Username: "monitor", AuthProtocol: "SHA256", AuthPassphrase: "authsecret",
			PrivProtocol: "CHACHA20", PrivPassphrase: "privsecret",
		}, wantError: "unsupported"},
		{name: "short authentication secret", credentials: &V3Credentials{
			Username: "monitor", AuthProtocol: "SHA256", AuthPassphrase: "short",
		}, wantError: "at least 8 bytes"},
		{name: "short privacy secret", credentials: &V3Credentials{
			Username: "monitor", AuthProtocol: "SHA256", AuthPassphrase: "authsecret",
			PrivProtocol: "AES", PrivPassphrase: "short",
		}, wantError: "at least 8 bytes"},
		{name: "oversized context", credentials: &V3Credentials{
			Username: "monitor", ContextName: strings.Repeat("x", 33),
		}, wantError: "exceeds 32 bytes"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := ValidateV3Credentials(test.credentials)
			if err == nil || !strings.Contains(err.Error(), test.wantError) {
				t.Fatalf("ValidateV3Credentials() error = %v, want containing %q", err, test.wantError)
			}
		})
	}
}

func TestValidateV3CredentialsAcceptsSupportedSecurityLevels(t *testing.T) {
	tests := []V3Credentials{
		{Username: "monitor"},
		{Username: "monitor", AuthProtocol: "SHA", AuthPassphrase: "authsecret"},
		{
			Username: "monitor", AuthProtocol: "SHA512", AuthPassphrase: "authsecret",
			PrivProtocol: "AES192", PrivPassphrase: "privsecret",
		},
	}
	for _, credentials := range tests {
		if err := ValidateV3Credentials(&credentials); err != nil {
			t.Errorf("ValidateV3Credentials(%+v) error = %v", credentials, err)
		}
	}
}

func TestIsWeakV3FlagsOnlyMD5AndDES(t *testing.T) {
	tests := []struct {
		name  string
		creds *V3Credentials
		want  bool
	}{
		{name: "nil", creds: nil, want: false},
		{name: "noAuthNoPriv", creds: &V3Credentials{Username: "m"}, want: false},
		{name: "SHA authNoPriv", creds: &V3Credentials{Username: "m", AuthProtocol: "SHA", AuthPassphrase: "authsecret"}, want: false},
		{name: "SHA256 AES", creds: &V3Credentials{Username: "m", AuthProtocol: "SHA256", AuthPassphrase: "authsecret", PrivProtocol: "AES", PrivPassphrase: "privsecret"}, want: false},
		{name: "SHA512 AES256", creds: &V3Credentials{Username: "m", AuthProtocol: "SHA512", AuthPassphrase: "authsecret", PrivProtocol: "AES256", PrivPassphrase: "privsecret"}, want: false},
		{name: "MD5 auth", creds: &V3Credentials{Username: "m", AuthProtocol: "MD5", AuthPassphrase: "authsecret"}, want: true},
		{name: "md5 lower case", creds: &V3Credentials{Username: "m", AuthProtocol: " md5 ", AuthPassphrase: "authsecret"}, want: true},
		{name: "DES privacy", creds: &V3Credentials{Username: "m", AuthProtocol: "SHA256", AuthPassphrase: "authsecret", PrivProtocol: "DES", PrivPassphrase: "privsecret"}, want: true},
		{name: "MD5 and DES", creds: &V3Credentials{Username: "m", AuthProtocol: "MD5", AuthPassphrase: "authsecret", PrivProtocol: "DES", PrivPassphrase: "privsecret"}, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsWeakV3(tt.creds); got != tt.want {
				t.Fatalf("IsWeakV3() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestVersionPermitsOnlyTheMinimumAndAbove(t *testing.T) {
	tests := []struct {
		floor Version
		v     Version
		want  bool
	}{
		{floor: "", v: V1, want: true},
		{floor: "", v: V2c, want: true},
		{floor: "", v: V3, want: true},
		{floor: V1, v: V1, want: true},
		{floor: V2c, v: V1, want: false},
		{floor: V2c, v: V2c, want: true},
		{floor: V2c, v: V3, want: true},
		{floor: V3, v: V1, want: false},
		{floor: V3, v: V2c, want: false},
		{floor: V3, v: V3, want: true},
		{floor: V1, v: "", want: false},
		{floor: V1, v: "v4", want: false},
	}
	for _, tt := range tests {
		if got := tt.floor.Permits(tt.v); got != tt.want {
			t.Errorf("Version(%q).Permits(%q) = %v, want %v", tt.floor, tt.v, got, tt.want)
		}
	}
}

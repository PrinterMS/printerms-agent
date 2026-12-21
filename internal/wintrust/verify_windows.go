//go:build windows

package wintrust

import (
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	cmsgSignerCountParam    = 5
	cmsgSignerInfoParam     = 6
	wssVerifySpecific       = 0x00000001
	wssGetSecondarySigCount = 0x00000002
)

var (
	crypt32              = windows.NewLazySystemDLL("crypt32.dll")
	procCryptMsgGetParam = crypt32.NewProc("CryptMsgGetParam")
	procCryptMsgClose    = crypt32.NewProc("CryptMsgClose")
	codeSigningOID       = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 3}
)

type cryptAttributes struct {
	Count      uint32
	Attributes unsafe.Pointer
}

type cmsgSignerInfo struct {
	Version                 uint32
	Issuer                  windows.CertNameBlob
	SerialNumber            windows.CryptIntegerBlob
	HashAlgorithm           windows.CryptAlgorithmIdentifier
	HashEncryptionAlgorithm windows.CryptAlgorithmIdentifier
	EncryptedHash           windows.CryptDataBlob
	AuthenticatedAttributes cryptAttributes
	UnauthenticatedAttrs    cryptAttributes
}

// ADR-0130
func VerifyExecutable(path, expectedIdentityEKU string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect signed executable: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("signed executable is not a regular file")
	}
	if err := verifyWindowsPolicy(path); err != nil {
		return err
	}
	certificate, err := signerCertificate(path)
	if err != nil {
		return err
	}
	identityOID, err := parseOID(expectedIdentityEKU)
	if err != nil {
		return fmt.Errorf("parse pinned PrinterMS signer identity: %w", err)
	}
	if !certificateHasEKU(certificate, codeSigningOID) {
		return errors.New("the Authenticode signer is not authorized for code signing")
	}
	if !certificateHasEKU(certificate, identityOID) {
		return errors.New("the Authenticode signer is not the pinned PrinterMS identity")
	}
	return nil
}

func verifyWindowsPolicy(path string) error {
	pathPointer, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return fmt.Errorf("encode executable path: %w", err)
	}
	file := windows.WinTrustFileInfo{
		Size:     uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})),
		FilePath: pathPointer,
	}
	signatureSettings := windows.WinTrustSignatureSettings{
		Size:  uint32(unsafe.Sizeof(windows.WinTrustSignatureSettings{})),
		Index: 0,
		Flags: wssVerifySpecific | wssGetSecondarySigCount,
	}
	data := windows.WinTrustData{
		Size:                            uint32(unsafe.Sizeof(windows.WinTrustData{})),
		UIChoice:                        windows.WTD_UI_NONE,
		RevocationChecks:                windows.WTD_REVOKE_WHOLECHAIN,
		UnionChoice:                     windows.WTD_CHOICE_FILE,
		StateAction:                     windows.WTD_STATEACTION_VERIFY,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(&file),
		ProvFlags:                       windows.WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT | windows.WTD_DISABLE_MD2_MD4,
		UIContext:                       windows.WTD_UICONTEXT_INSTALL,
		SignatureSettings:               &signatureSettings,
	}
	verifyErr := windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &data)
	verifiedSignatureIndex := signatureSettings.VerifiedSigIndex
	secondarySignatureCount := signatureSettings.SecondarySigs
	data.StateAction = windows.WTD_STATEACTION_CLOSE
	closeErr := windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &data)
	if verifyErr != nil {
		return fmt.Errorf("Windows rejected the Authenticode signature: %w", verifyErr)
	}
	if closeErr != nil {
		return fmt.Errorf("release Windows signature verification state: %w", closeErr)
	}
	return validateSingleVerifiedSignature(verifiedSignatureIndex, secondarySignatureCount)
}

func signerCertificate(path string) (*x509.Certificate, error) {
	pathPointer, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, fmt.Errorf("encode executable path: %w", err)
	}
	var store windows.Handle
	var message windows.Handle
	if err := windows.CryptQueryObject(
		windows.CERT_QUERY_OBJECT_FILE,
		unsafe.Pointer(pathPointer),
		windows.CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
		windows.CERT_QUERY_FORMAT_FLAG_BINARY,
		0,
		nil, nil, nil,
		&store,
		&message,
		nil,
	); err != nil {
		return nil, fmt.Errorf("read Authenticode envelope: %w", err)
	}
	defer func() { _ = windows.CertCloseStore(store, 0) }()
	defer cryptMsgClose(message)

	signer, err := readSignerInfo(message)
	if err != nil {
		return nil, err
	}
	lookup := windows.CertInfo{Issuer: signer.Issuer, SerialNumber: signer.SerialNumber}
	context, err := windows.CertFindCertificateInStore(
		store,
		windows.X509_ASN_ENCODING|windows.PKCS_7_ASN_ENCODING,
		0,
		windows.CERT_FIND_SUBJECT_CERT,
		unsafe.Pointer(&lookup),
		nil,
	)
	if err != nil {
		return nil, fmt.Errorf("locate Authenticode signer certificate: %w", err)
	}
	defer func() { _ = windows.CertFreeCertificateContext(context) }()
	encoded := append([]byte(nil), unsafe.Slice(context.EncodedCert, int(context.Length))...)
	certificate, err := x509.ParseCertificate(encoded)
	if err != nil {
		return nil, fmt.Errorf("parse Authenticode signer certificate: %w", err)
	}
	return certificate, nil
}

// ADR-0130
func readSignerInfo(message windows.Handle) (*cmsgSignerInfo, error) {
	var signerCount uint32
	signerCountSize := uint32(unsafe.Sizeof(signerCount))
	result, _, callErr := procCryptMsgGetParam.Call(
		uintptr(message),
		cmsgSignerCountParam,
		0,
		uintptr(unsafe.Pointer(&signerCount)),
		uintptr(unsafe.Pointer(&signerCountSize)),
	)
	if result == 0 {
		return nil, fmt.Errorf("read Authenticode signer count: %w", callErr)
	}
	if err := validateSingleSignerEnvelope(signerCount); err != nil {
		return nil, err
	}

	var size uint32
	result, _, callErr = procCryptMsgGetParam.Call(
		uintptr(message),
		cmsgSignerInfoParam,
		0,
		0,
		uintptr(unsafe.Pointer(&size)),
	)
	if result == 0 {
		return nil, fmt.Errorf("measure Authenticode signer information: %w", callErr)
	}
	if size < uint32(unsafe.Sizeof(cmsgSignerInfo{})) || size > 1<<20 {
		return nil, errors.New("Authenticode signer information has an invalid size")
	}
	buffer := make([]byte, size)
	result, _, callErr = procCryptMsgGetParam.Call(
		uintptr(message),
		cmsgSignerInfoParam,
		0,
		uintptr(unsafe.Pointer(&buffer[0])),
		uintptr(unsafe.Pointer(&size)),
	)
	if result == 0 {
		return nil, fmt.Errorf("read Authenticode signer information: %w", callErr)
	}
	return (*cmsgSignerInfo)(unsafe.Pointer(&buffer[0])), nil
}

func cryptMsgClose(message windows.Handle) {
	if message != 0 {
		_, _, _ = procCryptMsgClose.Call(uintptr(message))
	}
}

func parseOID(value string) (asn1.ObjectIdentifier, error) {
	var result asn1.ObjectIdentifier
	for _, component := range strings.Split(value, ".") {
		var number int
		if _, err := fmt.Sscanf(component, "%d", &number); err != nil || number < 0 {
			return nil, errors.New("invalid object identifier")
		}
		result = append(result, number)
	}
	if len(result) < 2 {
		return nil, errors.New("invalid object identifier")
	}
	return result, nil
}

func certificateHasEKU(certificate *x509.Certificate, expected asn1.ObjectIdentifier) bool {
	for _, usage := range certificate.ExtKeyUsage {
		if usage == x509.ExtKeyUsageCodeSigning && expected.Equal(codeSigningOID) {
			return true
		}
	}
	for _, usage := range certificate.UnknownExtKeyUsage {
		if usage.Equal(expected) {
			return true
		}
	}
	return false
}

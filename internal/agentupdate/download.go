package agentupdate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/atomicfile"
	"github.com/PrinterMS/printerms-agent/internal/cloudtransport"
)

// ADR-0093
const artifactDownloadTimeout = 10 * time.Minute

// ADR-0093
const maxArtifactRedirects = 3

// ADR-0093
var artifactRedirectHosts = map[string]bool{
	"release-assets.githubusercontent.com": true,
	"objects.githubusercontent.com":        true,
}

// ADR-0093
var allowArtifactRedirect = func(target *url.URL) bool {
	if target.Scheme != "https" || target.User != nil {
		return false
	}
	if port := target.Port(); port != "" && port != "443" {
		return false
	}
	return artifactRedirectHosts[strings.ToLower(target.Hostname())]
}

func artifactRedirectPolicy(request *http.Request, via []*http.Request) error {
	if len(via) > maxArtifactRedirects {
		return fmt.Errorf("update artifact download stopped after %d redirects", maxArtifactRedirects)
	}
	if !allowArtifactRedirect(request.URL) {
		return fmt.Errorf("%w: refusing update artifact redirect to %s://%s", errRedirectRefused, request.URL.Scheme, request.URL.Host)
	}
	return nil
}

// ADR-0093
func withoutRequestURL(err error) error {
	var urlError *url.Error
	if errors.As(err, &urlError) {
		return urlError.Err
	}
	return err
}

type Fallback func(ctx context.Context, version string, artifact Artifact) (*http.Request, error)

// ADR-0093
func DownloadCandidateWithFallback(
	ctx context.Context,
	httpClient *http.Client,
	verified *Verified,
	now time.Time,
	goos, goarch, directory string,
	fallback Fallback,
) (string, error) {
	if verified == nil || verified.Expired(now.UTC()) {
		return "", errors.New("a live verified update manifest is required")
	}
	artifact, found := verified.ArtifactFor(goos, goarch)
	if !found {
		return "", fmt.Errorf("signed update manifest has no artifact for %s_%s", goos, goarch)
	}
	if httpClient == nil {
		httpClient = defaultArtifactClient()
	}
	if err := ensurePrivateDirectory(directory); err != nil {
		return "", err
	}
	finalPath := CandidatePath(directory, artifact.SHA256)
	if matches, err := fileMatchesArtifact(finalPath, artifact); err == nil && matches {
		return finalPath, nil
	}

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, artifact.URL, nil)
	if err != nil {
		return "", fmt.Errorf("build update artifact request: %w", err)
	}
	client := *httpClient
	client.CheckRedirect = artifactRedirectPolicy
	client.Timeout = artifactDownloadTimeout
	primaryErr := fetchCandidate(&client, request, artifact, directory, finalPath)
	if primaryErr == nil {
		return finalPath, nil
	}
	if fallback == nil || ctx.Err() != nil {
		return "", primaryErr
	}
	fallbackRequest, err := fallback(ctx, verified.Manifest.Version, artifact)
	if err != nil {
		return "", primaryErr
	}
	fallbackClient := *httpClient
	fallbackClient.CheckRedirect = func(*http.Request, []*http.Request) error { return errRedirectRefused }
	fallbackClient.Timeout = artifactDownloadTimeout
	if fallbackErr := fetchCandidate(&fallbackClient, fallbackRequest, artifact, directory, finalPath); fallbackErr != nil {
		return "", WithDetail(FailureDetail(primaryErr), fmt.Errorf("%w (API-host fallback: %v)", primaryErr, fallbackErr))
	}
	return finalPath, nil
}

// ADR-0093
func defaultArtifactClient() *http.Client {
	return &http.Client{Transport: cloudtransport.New(cloudtransport.Options{})}
}

func fetchCandidate(client *http.Client, request *http.Request, artifact Artifact, directory, finalPath string) error {
	request.Header.Set("Accept-Encoding", "identity")
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("download update artifact: %w", withoutRequestURL(err))
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return &HTTPStatusError{StatusCode: response.StatusCode}
	}
	if response.Uncompressed {
		return errArtifactCompressed
	}
	if response.ContentLength >= 0 && response.ContentLength != artifact.Size {
		return fmt.Errorf("%w: Content-Length = %d, want %d", errArtifactSize, response.ContentLength, artifact.Size)
	}

	temporary, err := atomicfile.CreatePrivateTemp(directory, ".candidate-")
	if err != nil {
		return fmt.Errorf("create update candidate: %w", err)
	}
	temporaryPath := temporary.Name()
	remove := true
	defer func() {
		_ = temporary.Close()
		if remove {
			_ = os.Remove(temporaryPath)
		}
	}()
	if err := temporary.Chmod(0o600); err != nil {
		return fmt.Errorf("secure update candidate: %w", err)
	}
	hash := sha256.New()
	written, err := io.Copy(io.MultiWriter(temporary, hash), io.LimitReader(response.Body, artifact.Size+1))
	if err != nil {
		return fmt.Errorf("stream update artifact: %w", err)
	}
	if written != artifact.Size {
		return fmt.Errorf("%w: size = %d, want %d", errArtifactSize, written, artifact.Size)
	}
	if digest := hex.EncodeToString(hash.Sum(nil)); digest != artifact.SHA256 {
		return errArtifactDigest
	}
	if err := temporary.Sync(); err != nil {
		return fmt.Errorf("sync update candidate: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close update candidate: %w", err)
	}
	if err := replaceFile(temporaryPath, finalPath); err != nil {
		return fmt.Errorf("publish update candidate: %w", err)
	}
	remove = false
	return nil
}

// ADR-0093
func CandidatePath(directory, digest string) string {
	return filepath.Join(directory, "candidate-"+digest)
}

// ADR-0093
func VerifyCandidateFile(path string, artifact Artifact) error {
	matches, err := fileMatchesArtifact(path, artifact)
	if err != nil {
		return err
	}
	if !matches {
		return errors.New("update candidate does not match signed artifact")
	}
	return nil
}

func fileMatchesArtifact(path string, artifact Artifact) (bool, error) {
	pathInfo, err := os.Lstat(path)
	if err != nil {
		return false, err
	}
	if !pathInfo.Mode().IsRegular() {
		return false, nil
	}
	file, err := os.Open(path) //nolint:gosec // deterministic private candidate path
	if err != nil {
		return false, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() || info.Size() != artifact.Size {
		return false, nil
	}
	hash := sha256.New()
	read, err := io.Copy(hash, io.LimitReader(file, artifact.Size+1))
	if err != nil || read != artifact.Size {
		return false, err
	}
	return hex.EncodeToString(hash.Sum(nil)) == artifact.SHA256, nil
}

func ensurePrivateDirectory(path string) error {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return fmt.Errorf("create update candidate directory: %w", err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect update candidate directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("update candidate directory must be a real directory")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("update candidate directory permissions %o are broader than 0700", info.Mode().Perm())
	}
	return nil
}

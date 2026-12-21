package windowsinstaller

import (
	"errors"
	"fmt"
	"strings"

	"golang.org/x/mod/semver"
)

func normalizeSemver(value string) (string, error) {
	value = strings.TrimSpace(value)
	if !strings.HasPrefix(value, "v") {
		value = "v" + value
	}
	if !semver.IsValid(value) {
		return "", fmt.Errorf("invalid semantic version %q", value)
	}
	return value, nil
}

func rejectSemverDowngrade(candidate, installed string) error {
	candidate, err := normalizeSemver(candidate)
	if err != nil {
		return err
	}
	installed, err = normalizeSemver(installed)
	if err != nil {
		return err
	}
	if semver.Compare(candidate, installed) < 0 {
		return fmt.Errorf("installed=%s candidate=%s", installed, candidate)
	}
	return nil
}

// ADR-0126
func rejectCoreVersionDowngrade(candidate, installedCore string, hasExactInstalledVersion bool) error {
	candidate, err := normalizeSemver(candidate)
	if err != nil {
		return err
	}
	installedCore, err = normalizeSemver(installedCore)
	if err != nil {
		return err
	}
	candidateCore := semverCore(candidate)
	installedCore = semverCore(installedCore)
	comparison := semver.Compare(candidateCore, installedCore)
	if comparison < 0 {
		return fmt.Errorf("installed core=%s candidate=%s", installedCore, candidate)
	}
	if comparison == 0 && !hasExactInstalledVersion && semver.Prerelease(candidate) != "" {
		return errors.New("cannot prove a prerelease candidate is newer than a legacy install with the same numeric version")
	}
	return nil
}

func semverCore(value string) string {
	if index := strings.IndexAny(value, "-+"); index >= 0 {
		return value[:index]
	}
	return value
}

// ADR-0126
func isRepair(candidate, installedCore string) bool {
	candidate, err := normalizeSemver(candidate)
	if err != nil {
		return false
	}
	installedCore, err = normalizeSemver(installedCore)
	if err != nil {
		return false
	}
	return semver.Compare(semverCore(candidate), semverCore(installedCore)) == 0
}

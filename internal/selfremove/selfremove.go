package selfremove

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type Plan struct {
	BinaryPath string
	ConfigPath string
	DataDir    string
}

type StagedCleanup struct {
	commit             func() error
	helperStopsProcess bool
	done               bool
	err                error
}

func (s *StagedCleanup) Commit() error {
	if s.done {
		return s.err
	}
	s.done = true
	if s.commit != nil {
		s.err = s.commit()
	}
	return s.err
}

func (s *StagedCleanup) HelperStopsProcess() bool { return s.helperStopsProcess }

type platformStage struct {
	commit             func() error
	helperStopsProcess bool
}

// ADR-0103
func Stage(p Plan) (*StagedCleanup, error) {
	validated, err := validatePlan(p)
	if err != nil {
		return nil, err
	}
	platform, err := stageCleaner(validated)
	if err != nil {
		return nil, err
	}
	return &StagedCleanup{commit: platform.commit, helperStopsProcess: platform.helperStopsProcess}, nil
}

func validatePlan(p Plan) (Plan, error) {
	var err error
	if p.BinaryPath, err = validateRemovalPath("binary", p.BinaryPath, false); err != nil {
		return Plan{}, err
	}
	if p.ConfigPath, err = validateRemovalPath("config", p.ConfigPath, true); err != nil {
		return Plan{}, err
	}
	if p.DataDir, err = validateRemovalPath("data directory", p.DataDir, true); err != nil {
		return Plan{}, err
	}
	return p, nil
}

func validateRemovalPath(label, path string, optional bool) (string, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		if optional {
			return "", nil
		}
		return "", fmt.Errorf("%s path is empty", label)
	}
	if strings.ContainsAny(path, "\r\n") {
		return "", fmt.Errorf("%s path contains a line break", label)
	}
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("%s path must be absolute: %q", label, path)
	}
	cleaned := filepath.Clean(path)
	if isProtectedRemovalRoot(cleaned) {
		return "", fmt.Errorf("refusing to remove protected %s path %q", label, cleaned)
	}
	return cleaned, nil
}

func isProtectedRemovalRoot(path string) bool {
	volumeRoot := filepath.VolumeName(path) + string(filepath.Separator)
	if samePath(path, volumeRoot) {
		return true
	}
	protected := []string{
		"/root", "/home", "/Users", "/etc", "/var", "/usr", "/opt", "/tmp", "/Library",
		os.Getenv("SystemRoot"), os.Getenv("ProgramData"), os.Getenv("ProgramFiles"),
		os.Getenv("ProgramFiles(x86)"), os.Getenv("USERPROFILE"), os.TempDir(),
	}
	if home, err := os.UserHomeDir(); err == nil {
		protected = append(protected, home)
	}
	for _, candidate := range protected {
		if candidate != "" && samePath(path, filepath.Clean(candidate)) {
			return true
		}
	}
	return false
}

func samePath(a, b string) bool {
	return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
}

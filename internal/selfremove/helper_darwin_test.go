//go:build darwin

package selfremove

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const collectorPlistFixture = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.printerms.agent</string>
  <key>UserName</key><string>USERNAME</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/printerms-agent</string>
    <string>--config</string>
    <string>/Library/Application Support/PrinterMS/Agent/agent.json</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict><key>PRINTERMS_LANGUAGE</key><string>hu</string></dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <!-- Separate file: the agent's own rotating logger owns agent.log. -->
  <key>StandardErrorPath</key><string>/Library/Application Support/PrinterMS/Agent/Data/agent.stderr.log</string>
</dict>
</plist>
`

func writeCollectorPlist(t *testing.T, userName string, mode os.FileMode) string {
	t.Helper()
	body := collectorPlistFixture
	if userName == "" {
		body = strings.Replace(body, "  <key>UserName</key><string>USERNAME</string>\n", "", 1)
	} else {
		body = strings.Replace(body, "USERNAME", userName, 1)
	}
	path := filepath.Join(t.TempDir(), "com.printerms.agent.plist")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func currentUID() uint32 { return uint32(os.Geteuid()) }

func TestReadCollectorPlistReturnsTheUserAndFixedProgramArguments(t *testing.T) {
	path := writeCollectorPlist(t, "_printerms", 0o644)
	got, err := readCollectorPlist(path, currentUID())
	if err != nil {
		t.Fatalf("readCollectorPlist: %v", err)
	}
	if got.UserName != "_printerms" {
		t.Fatalf("UserName = %q, want _printerms", got.UserName)
	}
	want := []string{
		"/usr/local/bin/printerms-agent", "--config", "/Library/Application Support/PrinterMS/Agent/agent.json",
	}
	if !slices.Equal(got.ProgramArguments, want) {
		t.Fatalf("ProgramArguments = %q, want %q", got.ProgramArguments, want)
	}
}

func TestReadCollectorPlistWithoutAUserNameParsesToAnEmptyUser(t *testing.T) {
	got, err := readCollectorPlist(writeCollectorPlist(t, "", 0o644), currentUID())
	if err != nil {
		t.Fatalf("readCollectorPlist: %v", err)
	}
	if got.UserName != "" {
		t.Fatalf("UserName = %q, want empty for a not yet migrated plist", got.UserName)
	}
}

func TestReadCollectorPlistRejectsAnythingANonRootUserCouldHaveWritten(t *testing.T) {
	t.Run("owned by someone else", func(t *testing.T) {
		path := writeCollectorPlist(t, "_printerms", 0o644)
		if _, err := readCollectorPlist(path, currentUID()+1); err == nil {
			t.Fatal("a plist not owned by the trusted owner was accepted")
		}
	})
	for name, mode := range map[string]os.FileMode{"group-writable": 0o664, "world-writable": 0o646} {
		t.Run(name, func(t *testing.T) {
			path := writeCollectorPlist(t, "_printerms", mode)
			if _, err := readCollectorPlist(path, currentUID()); err == nil {
				t.Fatalf("a %s plist was accepted", name)
			}
		})
	}
	t.Run("symlink", func(t *testing.T) {
		target := writeCollectorPlist(t, "_printerms", 0o644)
		link := filepath.Join(t.TempDir(), "com.printerms.agent.plist")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if _, err := readCollectorPlist(link, currentUID()); err == nil {
			t.Fatal("a symlinked plist was accepted")
		}
	})
	t.Run("not a plist", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "bad.plist")
		if err := os.WriteFile(path, []byte("<plist><dict><key>UserName</key>"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := readCollectorPlist(path, currentUID()); err == nil {
			t.Fatal("a truncated plist was accepted")
		}
	})
	t.Run("oversized", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "big.plist")
		big := strings.Replace(collectorPlistFixture, "USERNAME", "_printerms", 1) + strings.Repeat("<!-- padding -->\n", 8192)
		if err := os.WriteFile(path, []byte(big), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := readCollectorPlist(path, currentUID()); err == nil {
			t.Fatal("an oversized plist was accepted")
		}
	})
}

func TestResolveCollectorUIDRequiresAnUnprivilegedNamedUser(t *testing.T) {
	lookup := func(name string) (uint32, error) {
		switch name {
		case "_printerms":
			return 301, nil
		case "root":
			return 0, nil
		}
		return 0, errors.New("unknown user " + name)
	}
	if uid, err := resolveCollectorUID("_printerms", lookup); err != nil || uid != 301 {
		t.Fatalf("resolveCollectorUID(_printerms) = %d, %v; want 301, nil", uid, err)
	}
	for name, user := range map[string]string{
		"missing UserName (collector still runs as root)": "",
		"root":         "root",
		"unknown user": "nobody-such-user",
	} {
		if uid, err := resolveCollectorUID(user, lookup); err == nil {
			t.Errorf("%s: resolveCollectorUID(%q) = %d, want an error", name, user, uid)
		}
	}
	zeroLookup := func(string) (uint32, error) { return 0, nil }
	if _, err := resolveCollectorUID("_printerms", zeroLookup); err == nil {
		t.Fatal("a user that resolves to UID 0 was accepted as the unprivileged collector")
	}
}

func TestValidateRootOwnedConfigRequiresTheFileAndItsDirectoryToBeClosedToTheCollector(t *testing.T) {
	stage := func(t *testing.T, fileMode, dirMode os.FileMode) string {
		t.Helper()
		dir := t.TempDir()
		path := filepath.Join(dir, "agent.json")
		if err := os.WriteFile(path, []byte(`{"data_dir":"x"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, fileMode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, dirMode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	if err := validateRootOwnedConfig(stage(t, 0o640, 0o750), currentUID()); err != nil {
		t.Fatalf("0640 config in a 0750 directory rejected: %v", err)
	}
	cases := map[string]struct {
		file, dir os.FileMode
		owner     uint32
	}{
		"owned by another user":           {0o640, 0o750, currentUID() + 1},
		"group-writable config":           {0o660, 0o750, currentUID()},
		"world-writable config":           {0o666, 0o750, currentUID()},
		"group-writable config directory": {0o640, 0o770, currentUID()},
		"world-writable config directory": {0o640, 0o757, currentUID()},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if err := validateRootOwnedConfig(stage(t, c.file, c.dir), c.owner); err == nil {
				t.Fatalf("%s was accepted", name)
			}
		})
	}
	t.Run("symlinked config", func(t *testing.T) {
		target := stage(t, 0o640, 0o750)
		link := filepath.Join(t.TempDir(), "agent.json")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if err := validateRootOwnedConfig(link, currentUID()); err == nil {
			t.Fatal("a symlinked config was accepted")
		}
	})
	t.Run("missing config", func(t *testing.T) {
		if err := validateRootOwnedConfig(filepath.Join(t.TempDir(), "agent.json"), currentUID()); err == nil {
			t.Fatal("a missing config was accepted")
		}
	})
}

func TestValidateDarwinPlanTakesPathsOnlyFromTheRootOwnedPlist(t *testing.T) {
	collector := collectorPlist{
		UserName: "_printerms",
		ProgramArguments: []string{
			"/usr/local/bin/printerms-agent", "--config", "/Library/Application Support/PrinterMS/Agent/agent.json",
		},
	}
	good := Plan{
		BinaryPath: "/usr/local/bin/printerms-agent",
		ConfigPath: "/Library/Application Support/PrinterMS/Agent/agent.json",
		DataDir:    "/Library/Application Support/PrinterMS/Agent/Data",
	}
	if err := validateDarwinPlan(good, collector); err != nil {
		t.Fatalf("plan that matches the plist rejected: %v", err)
	}
	for name, mutate := range map[string]func(p *Plan){
		"binary path differs from the plist": func(p *Plan) { p.BinaryPath = "/tmp/evil/printerms-agent" },
		"config path differs from the plist": func(p *Plan) { p.ConfigPath = "/Users/Shared/agent.json" },
		"empty binary path":                  func(p *Plan) { p.BinaryPath = "" },
		"empty config path":                  func(p *Plan) { p.ConfigPath = "" },
		"data dir outside the config dir":    func(p *Plan) { p.DataDir = "/Users/Shared/Data" },
		"data dir is the config dir":         func(p *Plan) { p.DataDir = "/Library/Application Support/PrinterMS/Agent" },
		"data dir is a protected root":       func(p *Plan) { p.DataDir = "/Library" },
		"data dir climbs out of the config dir": func(p *Plan) {
			p.DataDir = "/Library/Application Support/PrinterMS/Agent/Data/../../../.."
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := good
			mutate(&p)
			if err := validateDarwinPlan(p, collector); err == nil {
				t.Fatalf("%s: plan %+v was accepted", name, p)
			}
		})
	}
	t.Run("plist without a --config pair", func(t *testing.T) {
		broken := collector
		broken.ProgramArguments = []string{"/usr/local/bin/printerms-agent"}
		if err := validateDarwinPlan(good, broken); err == nil {
			t.Fatal("a plist that names no config was accepted")
		}
	})
}

func stageRequest(t *testing.T) (string, markerPaths) {
	t.Helper()
	dir := privateRuntimeDir(t)
	paths := protocolPaths(dir)
	for _, path := range []string{paths.request, paths.pending} {
		if err := writeMarker(path, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir, paths
}

func TestValidateDarwinHelperRequestAcceptsAPrivateEmptyRequestOfTheCollector(t *testing.T) {
	dir, paths := stageRequest(t)
	if err := validateDarwinHelperRequest(dir, paths, currentUID()); err != nil {
		t.Fatalf("valid request rejected: %v", err)
	}
}

func TestValidateDarwinHelperRequestRejectsAWrongOwner(t *testing.T) {
	t.Run("directory owned by someone other than the plist user", func(t *testing.T) {
		dir, paths := stageRequest(t)
		if err := validateDarwinHelperRequest(dir, paths, currentUID()+1); err == nil {
			t.Fatal("a request from a directory the plist user does not own was accepted")
		}
	})
	t.Run("unprivileged owner is not accepted as UID 0", func(t *testing.T) {
		dir, paths := stageRequest(t)
		err := validateDarwinHelperRequest(dir, paths, 0)
		if currentUID() != 0 && err == nil {
			t.Fatal("a request owned by an unprivileged user was accepted for UID 0")
		}
	})
}

func TestValidateDarwinHelperRequestRejectsWrongModeTypeAndContent(t *testing.T) {
	for name, mutate := range map[string]func(t *testing.T, dir string, paths markerPaths){
		"group-accessible directory": func(t *testing.T, dir string, _ markerPaths) {
			if err := os.Chmod(dir, 0o750); err != nil {
				t.Fatal(err)
			}
		},
		"world-readable directory": func(t *testing.T, dir string, _ markerPaths) {
			if err := os.Chmod(dir, 0o705); err != nil {
				t.Fatal(err)
			}
		},
		"request marker with a wider mode": func(t *testing.T, _ string, paths markerPaths) {
			if err := os.Chmod(paths.request, 0o644); err != nil {
				t.Fatal(err)
			}
		},
		"pending marker with a wider mode": func(t *testing.T, _ string, paths markerPaths) {
			if err := os.Chmod(paths.pending, 0o666); err != nil {
				t.Fatal(err)
			}
		},
		"missing pending marker": func(t *testing.T, _ string, paths markerPaths) {
			if err := os.Remove(paths.pending); err != nil {
				t.Fatal(err)
			}
		},
		"commit already present": func(t *testing.T, _ string, paths markerPaths) {
			if err := writeMarker(paths.commit, 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"acceptance already present": func(t *testing.T, _ string, paths markerPaths) {
			if err := writeMarker(paths.accepted, 0o400); err != nil {
				t.Fatal(err)
			}
		},
		"request marker carrying a path": func(t *testing.T, _ string, paths markerPaths) {
			if err := os.WriteFile(paths.request, []byte("/Library/Application Support/PrinterMS\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"pending marker carrying data": func(t *testing.T, _ string, paths markerPaths) {
			if err := os.WriteFile(paths.pending, []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"request marker is a symlink": func(t *testing.T, dir string, paths markerPaths) {
			target := filepath.Join(dir, "target")
			if err := writeMarker(target, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(paths.request); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, paths.request); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir, paths := stageRequest(t)
			mutate(t, dir, paths)
			if err := validateDarwinHelperRequest(dir, paths, currentUID()); err == nil {
				t.Fatalf("%s: request was accepted", name)
			}
		})
	}

	t.Run("runtime directory is a symlink", func(t *testing.T) {
		target, _ := stageRequest(t)
		link := filepath.Join(t.TempDir(), "AgentRuntime")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if err := validateDarwinHelperRequest(link, protocolPaths(link), currentUID()); err == nil {
			t.Fatal("a symlinked runtime directory was accepted")
		}
	})
}

func TestDefaultDarwinLayoutIsTheFixedInstallPaths(t *testing.T) {
	want := darwinLayout{
		CollectorPlist: "/Library/LaunchDaemons/com.printerms.agent.plist",
		UpdatePlist:    "/Library/LaunchDaemons/com.printerms.agent.update.plist",
		HelperPlist:    "/Library/LaunchDaemons/com.printerms.agent.decommission.plist",
		RuntimeDir:     "/Library/Application Support/PrinterMS/AgentRuntime",
		UpdateRoot:     "/Library/Application Support/PrinterMS/AgentUpdate",
	}
	if defaultDarwinLayout != want {
		t.Fatalf("defaultDarwinLayout = %+v, want %+v", defaultDarwinLayout, want)
	}
}

func fakeLaunchctl(t *testing.T, exitStatus int, watched ...string) (path, logPath string) {
	t.Helper()
	dir := t.TempDir()
	logPath = filepath.Join(dir, "calls.log")
	quoted := make([]string, 0, len(watched))
	for _, w := range watched {
		quoted = append(quoted, shellQuote(w))
	}
	script := "#!/bin/sh\nstate=gone\n"
	script += "for p in " + strings.Join(quoted, " ") + "; do [ ! -e \"$p\" ] || state=present; done\n"
	script += "printf '%s|%s\\n' \"$*\" \"$state\" >> " + shellQuote(logPath) + "\n"
	script += "exit " + strconv.Itoa(exitStatus) + "\n"
	path = filepath.Join(dir, "launchctl")
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return path, logPath
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

type installedMac struct {
	layout darwinLayout
	plan   Plan
}

func installMac(t *testing.T) installedMac {
	t.Helper()
	root := t.TempDir()
	mkdir := func(rel string) string {
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(path, 0o755); err != nil {
			t.Fatal(err)
		}
		return path
	}
	mkfile := func(rel string) string {
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	m := installedMac{}
	m.layout = darwinLayout{
		CollectorPlist: mkfile("LaunchDaemons/com.printerms.agent.plist"),
		UpdatePlist:    mkfile("LaunchDaemons/com.printerms.agent.update.plist"),
		HelperPlist:    mkfile("LaunchDaemons/com.printerms.agent.decommission.plist"),
		RuntimeDir:     mkdir("Support/PrinterMS/AgentRuntime"),
		UpdateRoot:     mkdir("Support/PrinterMS/AgentUpdate"),
	}
	mkfile("Support/PrinterMS/AgentRuntime/decommission.request")
	mkfile("Support/PrinterMS/AgentUpdate/printerms-agent.rollback")
	config := mkfile("Support/PrinterMS/Agent/agent.json")
	dataDir := mkdir("Support/PrinterMS/Agent/Data")
	mkfile("Support/PrinterMS/Agent/Data/device_token")
	mkfile("Support/PrinterMS/Agent/Data/outbox.db")
	mkfile("Support/PrinterMS/Agent/Data/agent-update-candidates/candidate-1")
	m.plan = Plan{BinaryPath: mkfile("bin/printerms-agent"), ConfigPath: config, DataDir: dataDir}
	return m
}

func assertGone(t *testing.T, paths ...string) {
	t.Helper()
	for _, path := range paths {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("%s still exists (err=%v)", path, err)
		}
	}
}

func TestCleanupDarwinInstallationRemovesBothDaemonsTheBinaryAndEveryDirectory(t *testing.T) {
	m := installMac(t)
	launchctl, callLog := fakeLaunchctl(t, 0, m.layout.CollectorPlist, m.layout.UpdatePlist, m.layout.HelperPlist, m.plan.BinaryPath)
	if err := cleanupDarwinInstallation(launchctl, m.layout, m.plan); err != nil {
		t.Fatalf("cleanupDarwinInstallation: %v", err)
	}
	assertGone(t,
		m.layout.CollectorPlist, m.layout.UpdatePlist, m.layout.HelperPlist,
		m.layout.RuntimeDir, m.layout.UpdateRoot,
		m.plan.BinaryPath, m.plan.DataDir, m.plan.ConfigPath, filepath.Dir(m.plan.ConfigPath),
	)

	raw, err := os.ReadFile(callLog)
	if err != nil {
		t.Fatal(err)
	}
	calls := strings.Split(strings.TrimSpace(string(raw)), "\n")
	var targets []string
	for _, call := range calls {
		args, _, _ := strings.Cut(call, "|")
		if !strings.HasPrefix(args, "bootout system/") {
			t.Errorf("unexpected launchctl call %q: only bootout of a system/<label> target is allowed", args)
		}
		targets = append(targets, strings.TrimPrefix(args, "bootout "))
	}
	for _, label := range []string{"system/com.printerms.agent", "system/com.printerms.agent.update"} {
		if !slices.Contains(targets, label) {
			t.Errorf("launchctl never booted out %s; calls: %q", label, targets)
		}
	}
	last := calls[len(calls)-1]
	if !strings.HasPrefix(last, "bootout system/com.printerms.agent.decommission|") {
		t.Fatalf("the last launchctl call = %q, want the helper's own bootout", last)
	}
	if !strings.HasSuffix(last, "|gone") {
		t.Errorf("the helper booted itself out before the daemons and binary were removed: %q", last)
	}
	collectorIndex := slices.Index(targets, "system/com.printerms.agent")
	helperIndex := slices.Index(targets, "system/com.printerms.agent.decommission")
	if collectorIndex < 0 || collectorIndex > helperIndex {
		t.Errorf("collector bootout order wrong: %q", targets)
	}
}

func TestCleanupDarwinInstallationStillRemovesFilesWhenLaunchctlFails(t *testing.T) {
	m := installMac(t)
	launchctl, _ := fakeLaunchctl(t, 113)
	_ = cleanupDarwinInstallation(launchctl, m.layout, m.plan)
	assertGone(t, m.layout.CollectorPlist, m.layout.UpdatePlist, m.layout.HelperPlist, m.plan.BinaryPath, m.plan.DataDir)
}

func TestCleanupDarwinInstallationDoesNotWidenIntoUnexpectedConfigDirectoryContent(t *testing.T) {
	m := installMac(t)
	stray := filepath.Join(filepath.Dir(m.plan.ConfigPath), "keep-me.txt")
	if err := os.WriteFile(stray, []byte("operator file"), 0o600); err != nil {
		t.Fatal(err)
	}
	launchctl, _ := fakeLaunchctl(t, 0)
	if err := cleanupDarwinInstallation(launchctl, m.layout, m.plan); err == nil {
		t.Error("cleanup reported success although the config directory still holds an unexpected file")
	}
	if _, err := os.Stat(stray); err != nil {
		t.Fatalf("an unexpected file in the config directory was deleted: %v", err)
	}
	assertGone(t, m.layout.CollectorPlist, m.layout.UpdatePlist, m.layout.HelperPlist, m.plan.BinaryPath, m.plan.DataDir, m.plan.ConfigPath)
}

func acceptAfterRequest(paths markerPaths, mode os.FileMode) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(paths.request); err == nil {
				_ = writeMarker(paths.accepted, mode)
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	return done
}

func TestStageLaunchdHelperUsesTwoPhaseFixedMarkers(t *testing.T) {
	runtimeDir := privateRuntimeDir(t)
	paths := protocolPaths(runtimeDir)
	done := acceptAfterRequest(paths, 0o400)

	platform, err := stagePrivilegedHelperAt(runtimeDir, time.Second, currentUID())
	if err != nil {
		t.Fatalf("stagePrivilegedHelperAt: %v", err)
	}
	<-done
	if !platform.helperStopsProcess {
		t.Fatal("the launchd helper owns the intentional collector stop; KeepAlive would respawn an ordinary exit")
	}
	if _, err := os.Stat(paths.commit); !os.IsNotExist(err) {
		t.Fatal("commit marker exists before Commit")
	}
	if err := platform.commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
	if info, err := os.Stat(paths.commit); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("committed marker = %v, %v", info, err)
	}
	if _, err := os.Stat(paths.pending); !os.IsNotExist(err) {
		t.Fatal("pending marker survived the atomic commit")
	}
}

func TestStageLaunchdHelperRejectsAWritableAcceptanceMarker(t *testing.T) {
	runtimeDir := privateRuntimeDir(t)
	paths := protocolPaths(runtimeDir)
	done := acceptAfterRequest(paths, 0o600)
	if _, err := stagePrivilegedHelperAt(runtimeDir, 100*time.Millisecond, currentUID()); err == nil {
		t.Fatal("a writable acceptance marker was trusted")
	}
	<-done
	if _, err := os.Stat(paths.request); !os.IsNotExist(err) {
		t.Error("request marker was left behind after a failed stage")
	}
}

func TestStageLaunchdHelperRejectsAnAcceptanceMarkerOfTheWrongOwner(t *testing.T) {
	runtimeDir := privateRuntimeDir(t)
	paths := protocolPaths(runtimeDir)
	done := acceptAfterRequest(paths, 0o400)
	if _, err := stagePrivilegedHelperAt(runtimeDir, 100*time.Millisecond, currentUID()+1); err == nil {
		t.Fatal("an acceptance marker owned by another user was trusted")
	}
	<-done
}

func TestStageLaunchdHelperRejectsAWrongRuntimeDirectory(t *testing.T) {
	t.Run("mode", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Chmod(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		if _, err := stagePrivilegedHelperAt(dir, time.Millisecond, currentUID()); err == nil {
			t.Fatal("a group-accessible runtime directory was accepted")
		}
	})
	t.Run("missing", func(t *testing.T) {
		if _, err := stagePrivilegedHelperAt(filepath.Join(t.TempDir(), "AgentRuntime"), time.Millisecond, currentUID()); err == nil {
			t.Fatal("a missing runtime directory was accepted")
		}
	})
	t.Run("symlink", func(t *testing.T) {
		target := privateRuntimeDir(t)
		link := filepath.Join(t.TempDir(), "AgentRuntime")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if _, err := stagePrivilegedHelperAt(link, time.Millisecond, currentUID()); err == nil {
			t.Fatal("a symlinked runtime directory was accepted")
		}
	})
}

func TestWaitForRequestSeesARequestThatArrivesShortlyAfterTheStart(t *testing.T) {
	path := filepath.Join(privateRuntimeDir(t), "decommission.request")
	go func() {
		time.Sleep(100 * time.Millisecond)
		_ = writeMarker(path, 0o600)
	}()
	if !waitForRequest(path, 2*time.Second) {
		t.Fatal("a request created 100 ms after the helper started was missed")
	}
}

func TestWaitForRequestGivesUpWithoutARequest(t *testing.T) {
	path := filepath.Join(privateRuntimeDir(t), "decommission.request")
	started := time.Now()
	if waitForRequest(path, 150*time.Millisecond) {
		t.Fatal("a missing request was reported")
	}
	if elapsed := time.Since(started); elapsed < 150*time.Millisecond {
		t.Fatalf("gave up after %s, before the %s wait", elapsed, 150*time.Millisecond)
	}
}

func TestWaitForRequestCountsAnyEntryAsARequestForValidation(t *testing.T) {
	dir := privateRuntimeDir(t)
	path := filepath.Join(dir, "decommission.request")
	if err := os.Symlink(filepath.Join(dir, "missing"), path); err != nil {
		t.Fatal(err)
	}
	if !waitForRequest(path, time.Millisecond) {
		t.Fatal("a dangling symlink request was treated as absent")
	}
	if err := validateDarwinHelperRequest(dir, protocolPaths(dir), currentUID()); err == nil {
		t.Fatal("a symlinked request passed validation")
	}
}

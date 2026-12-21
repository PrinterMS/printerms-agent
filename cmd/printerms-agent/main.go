package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/kardianos/service"

	"github.com/PrinterMS/printerms-agent/internal/agent"
	"github.com/PrinterMS/printerms-agent/internal/agentupdate"
	"github.com/PrinterMS/printerms-agent/internal/boundary"
	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/deviceauth"
	"github.com/PrinterMS/printerms-agent/internal/discovery"
	"github.com/PrinterMS/printerms-agent/internal/displaylanguage"
	"github.com/PrinterMS/printerms-agent/internal/installtoken"
	"github.com/PrinterMS/printerms-agent/internal/ledger"
	"github.com/PrinterMS/printerms-agent/internal/modeldefs"
	"github.com/PrinterMS/printerms-agent/internal/queue"
	"github.com/PrinterMS/printerms-agent/internal/selfremove"
	"github.com/PrinterMS/printerms-agent/internal/selfupdate"
)

var version = "0.1.0-dev"

const revokeConfirmation = "PRINTERMS_REVOKE_CONFIRMED"

// ADR-0060
var modelDefinitionTrustRoot string

// ADR-0060
var agentUpdateTrustRoot string

// ADR-0060
var windowsSignerIdentityEKU string

// ADR-0060
var windowsArtifactTrustMode string

// ADR-0060
var darwinDeveloperTeamID string

type program struct {
	cfg               *config.Config
	log               *slog.Logger
	svcLogger         service.Logger
	cancel            context.CancelFunc
	done              chan struct{}
	modelDefinitions  *modeldefs.Store
	shadowDefinitions *modeldefs.Store
	updateManifests   *agentupdate.Store
	updateStatus      *agentupdate.StatusStore
}

// ADR-0059
func (p *program) Start(service.Service) error {
	ctx, cancel := context.WithCancel(context.Background())
	p.cancel = cancel
	p.done = make(chan struct{})
	go p.run(ctx)
	return nil
}

// ADR-0059
func (p *program) run(ctx context.Context) {
	defer close(p.done)
	if err := p.runAgent(ctx); err != nil && !errors.Is(err, context.Canceled) {
		p.fatal(err)
	}
}

func (p *program) runAgent(ctx context.Context) error {
	q, err := queue.Open(p.cfg.OutboxPath())
	if err != nil {
		return fmt.Errorf("open outbox: %w", err)
	}
	defer func() { _ = q.Close() }()

	if _, err := boundary.LoadOrCreateLabelKey(p.cfg.DataDir); err != nil {
		p.log.Warn("evidence label key is unavailable", slog.String("error", err.Error()))
	}
	c := client.New(p.cfg.ServerURL, version, cloudClientOptions(p.cfg, client.WithToken(p.cfg.LoadToken()))...)
	ag := agent.New(p.cfg, c, q, version, p.log,
		agent.WithLedger(outboundLedger(p.cfg)),
		agent.WithModelDefinitions(p.modelDefinitions),
		agent.WithShadowModelDefinitions(p.shadowDefinitions),
		agent.WithUpdateManifests(p.updateManifests),
		agent.WithUpdateStatus(p.updateStatus),
		agent.WithSelfUpdatePlan(currentSelfUpdatePlan(p.cfg)),
	)
	return ag.Run(ctx)
}

// ADR-0059
func cloudClientOptions(cfg *config.Config, options ...client.Option) []client.Option {
	proxyURL, pins := cloudTransportSettings(cfg)
	return append(options, client.WithProxyURL(proxyURL), client.WithSPKIPins(pins), client.WithRecorder(outboundLedger(cfg)))
}

var (
	ledgerOnce    sync.Once
	processLedger *ledger.Ledger
)

// ADR-0647
func outboundLedger(cfg *config.Config) *ledger.Ledger {
	ledgerOnce.Do(func() {
		processLedger = ledger.Open(ledger.Options{
			Dir: cfg.LedgerDir(), Enabled: cfg.LedgerEnabled(), Required: cfg.Ledger.Required,
			MaxBytes: int64(cfg.Ledger.MaxMB) << 20, MaxAge: time.Duration(cfg.Ledger.MaxDays) * 24 * time.Hour,
		})
	})
	return processLedger
}

// ADR-0059
func cloudTransportSettings(cfg *config.Config) (proxyURL string, pins []string) {
	if !cfg.StrictTLS {
		return cfg.ProxyURL, nil
	}
	return cfg.ProxyURL, cfg.ServerSPKISHA256
}

func (p *program) fatal(err error) {
	p.log.Error("agent stopped with a fatal error; exiting for restart", slog.String("error", err.Error()))
	if p.svcLogger != nil {
		_ = p.svcLogger.Error("printerms-agent fatal: " + err.Error())
	}
	os.Exit(1)
}

func (p *program) Stop(service.Service) error {
	if p.cancel != nil {
		p.cancel()
	}
	if p.done != nil {
		<-p.done
	}
	return nil
}

type options struct {
	configPath                   string
	explicitConfig               bool
	svcAction                    string
	selfRevoke                   bool
	internalWindowsCleanup       string
	retryDeadLetters             bool
	printDataDir                 bool
	activate                     bool
	activationCode               bool
	privilegedDecommissionHelper bool
	privilegedUpdateHelper       bool
	privilegedUpdateTransaction  bool
	walkDevice                   string
	walkOut                      string
	check                        string
	checkOut                     string
	dryRun                       bool
	dryRunHosts                  string
	explainLabels                bool
	showVersion                  bool
}

func main() {
	opts, err := parseOptions(os.Args[1:])
	if errors.Is(err, flag.ErrHelp) {
		os.Exit(0)
	}
	if err != nil {
		os.Exit(2)
	}
	cfg, err := loadConfiguration(opts)
	if err != nil {
		os.Exit(1)
	}
	os.Exit(run(opts, cfg))
}

func parseOptions(args []string) (options, error) {
	var opts options
	flags := flag.NewFlagSet(os.Args[0], flag.ContinueOnError)
	flags.StringVar(&opts.configPath, "config", "agent.json", "path to the JSON config file")
	flags.StringVar(&opts.svcAction, "service", "", "service control action: install | uninstall | start | stop")
	flags.BoolVar(&opts.selfRevoke, "revoke", false, "revoke this device's token on the server, then exit (used by the uninstaller)")
	flags.StringVar(&opts.internalWindowsCleanup, "internal-windows-cleanup", "", "internal use only")
	flags.BoolVar(&opts.retryDeadLetters, "retry-dead-letters", false, "move preserved rejected telemetry back to the upload queue, then exit (stop the service first)")
	flags.BoolVar(&opts.printDataDir, "print-data-dir", false, "validate the configuration, print its resolved data directory, then exit (used by installers)")
	flags.BoolVar(&opts.activate, "activate", false, "wait for trusted-device approval, persist the device token, then exit")
	flags.BoolVar(&opts.activationCode, "activation-code", false, "print this agent's current activation code (waits up to 90s for one), then exit")
	flags.BoolVar(&opts.privilegedDecommissionHelper, "privileged-decommission-helper", false, "run the OS-managed privileged decommission helper")
	flags.BoolVar(&opts.privilegedUpdateHelper, "privileged-update-helper", false, "run the OS-managed privileged signed-update helper")
	flags.BoolVar(&opts.privilegedUpdateTransaction, "privileged-update-transaction", false, "internal use only")
	flags.StringVar(&opts.walkDevice, "walk-device", "", "dry run: walk the printer at this address exactly as a device-support request would, write the redacted result to --walk-out, send nothing, then exit")
	flags.StringVar(&opts.walkOut, "walk-out", "", "new output file for --walk-device")
	flags.StringVar(&opts.check, "check", "", "pre-sales check: find printers among these addresses/CIDR ranges (comma-separated), write a local compatibility report to --check-out, send nothing, then exit; needs no enrollment")
	flags.StringVar(&opts.checkOut, "check-out", "", "new HTML report file for --check (default "+defaultCheckOut+"; a .json copy is written next to it)")
	flags.BoolVar(&opts.dryRun, "dry-run", false, "collect once from --dry-run-hosts (or the configured scan ranges), print every request body the agent would send, send nothing, then exit")
	flags.StringVar(&opts.dryRunHosts, "dry-run-hosts", "", "printer addresses or CIDR ranges (comma-separated) for --dry-run")
	flags.BoolVar(&opts.explainLabels, "explain-labels", false, "with --dry-run: show each printer text next to what is sent and how its evidence label is formed")
	flags.BoolVar(&opts.showVersion, "version", false, "print the version and exit")
	if err := flags.Parse(args); err != nil {
		return options{}, err
	}
	flags.Visit(func(f *flag.Flag) { opts.explicitConfig = opts.explicitConfig || f.Name == "config" })
	return opts, nil
}

func (opts options) needsNoConfig() bool {
	return opts.showVersion || opts.internalWindowsCleanup != ""
}

func (opts options) checkMode() bool {
	return opts.check != "" || opts.checkOut != ""
}

func (opts options) absConfigPath() string {
	resolved := resolveConfigPath(opts.configPath, opts.explicitConfig, installedConfigPath(runtime.GOOS, os.Getenv("ProgramFiles")), configMayExist)
	absConfig, err := filepath.Abs(resolved)
	if err != nil {
		return resolved
	}
	return absConfig
}

func newBootLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
}

// ADR-0059
func loadConfiguration(opts options) (*config.Config, error) {
	if opts.needsNoConfig() {
		return nil, nil
	}
	bootLog := newBootLogger()
	absConfig := opts.absConfigPath()
	cfg, err := config.Load(absConfig)
	if opts.checkMode() {
		if err != nil {
			cfg = config.Bare()
		}
		return cfg, nil
	}
	if err != nil && opts.activationCode && errors.Is(err, fs.ErrPermission) {
		fmt.Fprintf(os.Stderr, activationCommandCatalog[displaylanguage.Current()].AdministratorRequired, deviceauth.ActivationCodeCommand("native"))
		return nil, err
	}
	if err != nil {
		if opts.svcAction != "stop" && opts.svcAction != "uninstall" {
			bootLog.Error("load config", slog.String("error", err.Error()))
			return nil, err
		}
		bootLog.Warn("config unreadable; continuing with defaults for service control", slog.String("error", err.Error()))
		cfg = config.Bare()
	}
	if _, statErr := os.Stat(absConfig); os.IsNotExist(statErr) {
		bootLog.Info("no config file; running from DCA_* environment variables", slog.String("path", absConfig))
	}
	return cfg, nil
}

func run(opts options, cfg *config.Config) int {
	bootLog := newBootLogger()
	switch {
	case opts.showVersion:
		fmt.Println(version)
		return 0
	case opts.internalWindowsCleanup != "":
		return exitOnError(bootLog, "Windows cleanup helper failed", selfremove.RunCleanup(opts.internalWindowsCleanup))
	case opts.checkMode():
		return exitOnError(bootLog, "compatibility check failed", runCheck(context.Background(), cfg, nil, opts.check, opts.checkOut, os.Stdout))
	case opts.printDataDir:
		fmt.Println(cfg.DataDir)
		return 0
	case opts.dryRun || opts.dryRunHosts != "" || opts.explainLabels:
		return exitOnError(bootLog, "dry run failed", runDryRun(context.Background(), cfg, nil, opts.dryRunHosts, opts.explainLabels, os.Stdout))
	case opts.walkDevice != "" || opts.walkOut != "":
		return exitOnError(bootLog, "device walk dry run failed", runWalkDryRun(context.Background(), cfg, nil, opts.walkDevice, opts.walkOut, os.Stdout))
	case opts.activationCode:
		return printActivationCode(cfg, os.Stdout, activationCodeWait, time.Now, time.Sleep)
	case opts.activate:
		return runActivate(cfg, bootLog)
	case opts.privilegedDecommissionHelper:
		return runPrivilegedDecommissionHelper(cfg, bootLog)
	case opts.privilegedUpdateHelper:
		return exitOnError(bootLog, "privileged signed-update helper", selfupdate.RunPrivilegedHelperMode(currentSelfUpdatePlan(cfg)))
	case opts.privilegedUpdateTransaction:
		return exitOnError(bootLog, "privileged signed-update transaction", selfupdate.RunPrivilegedTransaction(currentSelfUpdatePlan(cfg)))
	}
	return runService(opts, cfg, bootLog)
}

func exitOnError(log *slog.Logger, message string, err error) int {
	if err == nil {
		return 0
	}
	log.Error(message, slog.String("error", err.Error()))
	return 1
}

func runActivate(cfg *config.Config, bootLog *slog.Logger) int {
	err := activateInstallation(cfg, bootLog)
	if err == nil {
		return 0
	}
	if errors.Is(err, deviceauth.ErrActivationDenied) {
		if printErr := deviceauth.WriteDeniedBanner(os.Stderr, deviceauth.ActivationCodeCommand(cfg.RuntimeMode)); printErr != nil {
			bootLog.Warn("print rejected activation notice", slog.String("error", printErr.Error()))
		}
	}
	if errors.Is(err, deviceauth.ErrActivationExpired) {
		if printErr := printActivationExpired(os.Stderr); printErr != nil {
			bootLog.Warn("print expired activation notice", slog.String("error", printErr.Error()))
		}
	}
	bootLog.Error("activate installation", slog.String("error", err.Error()))
	return 1
}

func runPrivilegedDecommissionHelper(cfg *config.Config, bootLog *slog.Logger) int {
	exe, resolveErr := os.Executable()
	if resolveErr == nil {
		exe, resolveErr = filepath.EvalSymlinks(exe)
	}
	dataDir, dataErr := filepath.Abs(cfg.DataDir)
	if resolveErr != nil || dataErr != nil {
		bootLog.Error("resolve privileged decommission paths", slog.Any("executableError", resolveErr), slog.Any("dataError", dataErr))
		return 1
	}
	return exitOnError(bootLog, "privileged decommission helper", selfremove.RunPrivilegedHelper(selfremove.Plan{
		BinaryPath: exe, ConfigPath: cfg.Path, DataDir: dataDir,
	}))
}

// ADR-0059
func runService(opts options, cfg *config.Config, bootLog *slog.Logger) int {
	prg := &program{cfg: cfg}
	svcConfig := &service.Config{
		Name:        "printerms-agent",
		DisplayName: "PrinterMS Data Collection Agent",
		Description: "Discovers printers over SNMP or identity-gated IPP and reports telemetry to PrinterMS (outbound HTTPS only).",
		Arguments:   []string{"--config", opts.absConfigPath()},
		Option: service.KeyValue{
			"OnFailure":              "restart",
			"OnFailureDelayDuration": "10s",
			"OnFailureResetPeriod":   60,
		},
	}
	s, err := service.New(prg, svcConfig)
	if err != nil {
		bootLog.Error("create service", slog.String("error", err.Error()))
		return 1
	}

	interactive := service.Interactive()
	prg.log = newLogger(cfg, interactive)
	prg.modelDefinitions = loadModelDefinitions(cfg, prg.log)
	prg.shadowDefinitions = loadShadowModelDefinitions(cfg, prg.log)
	prg.updateManifests = loadUpdateManifests(cfg, prg.log)
	prg.updateStatus = loadUpdateStatus(cfg, prg.log)
	if sl, lerr := s.Logger(nil); lerr == nil {
		prg.svcLogger = sl
	}

	if cfg.IsInsecureServer() {
		prg.log.Warn("server_url is plain http://; the device token will travel unencrypted — use https:// in production")
	}

	if opts.selfRevoke {
		if err := revokeSelf(cfg, prg.log); err != nil {
			prg.log.Error("self-revoke was not confirmed; local identity must be preserved", slog.String("error", err.Error()))
			return 1
		}
		fmt.Println(revokeConfirmation)
		return 0
	}
	if opts.retryDeadLetters {
		return exitOnError(prg.log, "retry dead letters", retryPreservedTelemetry(cfg, prg.log))
	}

	if opts.svcAction != "" {
		if err := service.Control(s, opts.svcAction); err != nil {
			prg.log.Error("service control", slog.String("action", opts.svcAction), slog.String("error", err.Error()))
			return 1
		}
		prg.log.Info("service action completed", slog.String("action", opts.svcAction))
		return 0
	}

	return exitOnError(prg.log, "run", s.Run())
}

func installedConfigPath(goos, programFiles string) string {
	switch goos {
	case "linux":
		return "/etc/printerms-agent/agent.json"
	case "darwin":
		return "/Library/Application Support/PrinterMS/Agent/agent.json"
	case "windows":
		if programFiles == "" {
			return ""
		}
		return filepath.Join(programFiles, "PrinterMS", "Agent", "agent.json")
	}
	return ""
}

func resolveConfigPath(flagValue string, explicit bool, installed string, mayExist func(string) bool) string {
	if explicit || mayExist(flagValue) || installed == "" || !mayExist(installed) {
		return flagValue
	}
	return installed
}

// ADR-0059
func configMayExist(path string) bool {
	_, err := os.Stat(path)
	return err == nil || errors.Is(err, fs.ErrPermission)
}

func activateInstallation(configuration *config.Config, log *slog.Logger) error {
	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		hostname = "printerms-agent"
	}
	apiClient := client.New(configuration.ServerURL, version, cloudClientOptions(configuration, client.WithToken(configuration.LoadToken()))...)
	notify := func(notice deviceauth.Notice) {
		if err := deviceauth.WriteCodeBanner(os.Stdout, notice.UserCode, notice.ExpiresAt, deviceauth.ActivationCodeCommand(configuration.RuntimeMode)); err != nil {
			log.Warn("print activation notice", slog.String("error", err.Error()))
		}
		_ = deviceauth.WriteStatus(configuration.ActivationStatusPath(), deviceauth.Status{
			State: deviceauth.StatusWaiting, UserCode: notice.UserCode, ExpiresAt: notice.ExpiresAt,
		})
	}
	if configuration.InstallationTicket != "" {
		return deviceauth.Activate(context.Background(), configuration, apiClient, hostname, log, notify)
	}
	installToken := configuration.InstallToken
	if installToken == "" {
		stored, err := installtoken.Read(configuration.DataDir)
		if err != nil {
			log.Warn("ignoring unreadable install token file", slog.String("error", err.Error()))
			_ = installtoken.Remove(configuration.DataDir)
		}
		installToken = stored
	}
	return deviceauth.ActivatePublic(context.Background(), configuration, apiClient, log, deviceauth.PublicOptions{
		Hostname: hostname, LocalSubnets: discovery.LocalIPv4Subnets(), Notify: notify,
		RequestedCIDRs:      configuration.CIDRs,
		InstallToken:        installToken,
		InstallTokenRefused: func(string) { _ = installtoken.Remove(configuration.DataDir) },
		Store:               deviceauth.FileStore{Path: configuration.ActivationAuthorizationPath()},
		Approved: func(approval deviceauth.Approval) {
			_ = installtoken.Remove(configuration.DataDir)
			_ = deviceauth.WriteStatus(configuration.ActivationStatusPath(), deviceauth.Status{
				State: deviceauth.StatusApproved, OrganizationName: approval.OrganizationName,
				NetworkName: approval.NetworkName, NodeName: approval.NodeName,
			})
			if err := deviceauth.WriteApprovedBanner(os.Stdout, approval); err != nil {
				log.Warn("print activation approval", slog.String("error", err.Error()))
			}
		},
	})
}

const activationCodeWait = 90 * time.Second

func printActivationCode(configuration *config.Config, writer io.Writer, maxWait time.Duration, now func() time.Time, sleep func(time.Duration)) int {
	statusPath := configuration.ActivationStatusPath()
	deadline := now().Add(maxWait)
	resumeRequested := false
	for {
		status, statusErr := deviceauth.ReadStatus(statusPath)
		token, tokenErr := configuration.TokenState()
		if tokenErr != nil {
			_, _ = fmt.Fprintf(writer, "cannot read the device token: %v\n", tokenErr)
			return 1
		}
		if token != "" {
			if statusErr == nil && status.State == deviceauth.StatusApproved {
				_ = deviceauth.WriteApprovedBanner(writer, deviceauth.Approval{
					OrganizationName: status.OrganizationName, NetworkName: status.NetworkName, NodeName: status.NodeName,
				})
			} else {
				_, _ = fmt.Fprintln(writer, activationCommandCatalog[displaylanguage.Current()].Activated)
			}
			return 0
		}
		if statusErr == nil && status.HasCurrentCode(now()) {
			_ = deviceauth.WriteCodeBanner(writer, status.UserCode, status.ExpiresAt, deviceauth.ActivationCodeCommand(configuration.RuntimeMode))
			return 0
		}
		if !resumeRequested && statusErr == nil && (status.State == deviceauth.StatusDormant || status.State == deviceauth.StatusDenied) {
			if err := deviceauth.RequestResume(configuration.ActivationResumePath()); err != nil {
				_, _ = fmt.Fprintf(writer, activationCommandCatalog[displaylanguage.Current()].ResumeFailed, err)
				return 1
			}
			resumeRequested = true
		}
		if !now().Before(deadline) {
			_, _ = fmt.Fprintln(writer, activationCommandCatalog[displaylanguage.Current()].CodeUnavailable)
			return 1
		}
		sleep(2 * time.Second)
	}
}

func printActivationExpired(writer io.Writer) error {
	_, err := fmt.Fprintln(writer, activationCommandCatalog[displaylanguage.Current()].Expired)
	return err
}

func currentSelfUpdatePlan(cfg *config.Config) selfupdate.Plan {
	executable, err := os.Executable()
	if err == nil {
		executable = selfUpdateExecutablePath(executable, filepath.EvalSymlinks)
	} else {
		executable = ""
	}
	dataDir, err := filepath.Abs(cfg.DataDir)
	if err != nil {
		dataDir = cfg.DataDir
	}
	return selfupdate.Plan{
		BinaryPath: executable, ConfigPath: cfg.Path, DataDir: dataDir,
		TrustRootBase64: agentUpdateTrustRoot, CurrentVersion: version,
		WindowsArtifactTrustMode: windowsArtifactTrustMode,
		WindowsSignerIdentityEKU: windowsSignerIdentityEKU,
		DarwinDeveloperTeamID:    darwinDeveloperTeamID,
	}
}

func selfUpdateExecutablePath(executable string, resolve func(string) (string, error)) string {
	executable = filepath.Clean(executable)
	resolved, err := resolve(executable)
	if err != nil || !filepath.IsAbs(resolved) {
		return executable
	}
	return filepath.Clean(resolved)
}

func loadModelDefinitions(cfg *config.Config, log *slog.Logger) *modeldefs.Store {
	root, err := modeldefs.ParseTrustRoot(modelDefinitionTrustRoot)
	if err != nil {
		log.Warn("signed remote model definitions disabled; release has no valid trust root",
			slog.String("error", err.Error()))
		return nil
	}
	store := modeldefs.NewStore(cfg.ModelDefinitionsPath(), root, nil)
	if err := store.Load(); err != nil {
		log.Warn("persisted model definitions unavailable; compiled collectors remain active",
			slog.String("error", err.Error()))
	}
	return store
}

// ADR-0060
func loadShadowModelDefinitions(cfg *config.Config, log *slog.Logger) *modeldefs.Store {
	root, err := modeldefs.ParseTrustRoot(modelDefinitionTrustRoot)
	if err != nil {
		return nil
	}
	store := modeldefs.NewShadowStore(cfg.ShadowModelDefinitionsPath(), root, nil)
	if err := store.Load(); err != nil {
		log.Warn("persisted shadow model definitions unavailable", slog.String("error", err.Error()))
	}
	return store
}

// ADR-0060
func loadUpdateManifests(cfg *config.Config, log *slog.Logger) *agentupdate.Store {
	root, err := agentupdate.ParseTrustRoot(agentUpdateTrustRoot)
	if err != nil {
		log.Warn("signed agent updates disabled; release has no valid independent update trust root",
			slog.String("error", err.Error()))
		return nil
	}
	store := agentupdate.NewStore(cfg.UpdateManifestPath(), root, nil)
	if err := store.Load(); err != nil {
		log.Warn("persisted update manifest unavailable; printer collection remains active",
			slog.String("error", err.Error()))
	}
	return store
}

func loadUpdateStatus(cfg *config.Config, log *slog.Logger) *agentupdate.StatusStore {
	store := agentupdate.NewStatusStore(cfg.UpdateStatusPath(), nil)
	if err := store.Load(); err != nil {
		log.Warn("persisted update status unavailable; collection remains active",
			slog.String("error", err.Error()))
	}
	return store
}

// ADR-0059
func revokeSelf(cfg *config.Config, log *slog.Logger) error {
	token, err := config.ReadTokenFile(cfg.TokenPath())
	if err != nil {
		return fmt.Errorf("read device token for revocation: %w", err)
	}
	if token == "" {
		return errors.New("device token is empty; server-side revocation cannot be proven")
	}
	c := client.New(cfg.ServerURL, version, cloudClientOptions(cfg, client.WithToken(token))...)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := c.Revoke(ctx); err != nil {
		if errors.Is(err, client.ErrUnauthorized) {
			log.Info("device token is already rejected by the server")
			return nil
		}
		return fmt.Errorf("server-side device token revocation was not confirmed: %w", err)
	}
	log.Info("device token revoked on the server")
	return nil
}

func retryPreservedTelemetry(cfg *config.Config, log *slog.Logger) error {
	q, err := queue.Open(cfg.OutboxPath())
	if err != nil {
		return fmt.Errorf("open outbox (stop the running agent service first): %w", err)
	}
	defer func() { _ = q.Close() }()
	restored, err := q.RequeueDeadLetters(0)
	if err != nil {
		return fmt.Errorf("restore dead letters: %w", err)
	}
	log.Info("preserved telemetry returned to upload queue", slog.Int("batches", restored))
	return nil
}

// ADR-0059
func newLogger(cfg *config.Config, interactive bool) *slog.Logger {
	var w io.Writer = os.Stdout
	path := cfg.LogFile
	if path == "" && !interactive {
		path = filepath.Join(cfg.DataDir, "agent.log")
	}
	if path != "" {
		if rw, err := newRotatingWriter(path, 5<<20, 3); err == nil {
			w = io.MultiWriter(os.Stdout, rw)
		}
	}
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: slog.LevelInfo}))
}

package deviceauth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/proto"
)

const (
	minimumPollInterval = 5 * time.Second
	maximumRetryDelay   = 30 * time.Second
)

var (
	ErrActivationExpired = errors.New("activation code expired")
	ErrActivationDenied  = errors.New("activation was rejected by a PrinterMS user")
	ErrActivationDormant = errors.New("activation waited too long without approval")
)

type Notice struct {
	UserCode  string
	ExpiresAt time.Time
}

type NoticeFunc func(Notice)

// ADR-0099
type AuthorizationStore interface {
	Load() (AuthorizationState, error)
	Save(AuthorizationState) error
	Clear() error
}

// ADR-0099
type approvedTokenProtector interface {
	ProtectApprovedToken() error
}

// ADR-0099
type approvedTokenWriter interface {
	SaveApprovedToken(string) error
}

type authorizationClient interface {
	CreateDeviceAuthorization(context.Context, client.DeviceAuthorizationParams) (proto.DeviceAuthorizationResponse, error)
	PollDeviceAuthorization(context.Context, string) (proto.DeviceAuthorizationTokenResponse, error)
	SetToken(string)
}

type contextSleeper func(context.Context, time.Duration) bool

func Activate(
	ctx context.Context,
	configuration *config.Config,
	apiClient authorizationClient,
	hostname string,
	log *slog.Logger,
	notify NoticeFunc,
) error {
	return activate(ctx, configuration, apiClient, hostname, log, notify, sleepContext)
}

func activate(
	ctx context.Context,
	configuration *config.Config,
	apiClient authorizationClient,
	hostname string,
	log *slog.Logger,
	notify NoticeFunc,
	wait contextSleeper,
) error {
	token, err := configuration.TokenState()
	if err != nil {
		return err
	}
	if token != "" {
		if configuration.InstallationTicket != "" {
			return errors.New("fresh invitation activation requires empty isolated state; use the verified PrinterMS installer")
		}
		apiClient.SetToken(token)
		return nil
	}
	if err := configuration.EnsureDataDirWritable(); err != nil {
		return err
	}
	if configuration.InstallationTicket == "" {
		return errors.New("installation invitation ticket is required; use the private PrinterMS installation link")
	}

	state, err := newPreparedAuthorizationState()
	if err != nil {
		return err
	}
	return createAndCompleteAuthorization(ctx, configuration, apiClient, hostname, state, log, notify, wait)
}

func createAndCompleteAuthorization(
	ctx context.Context,
	configuration *config.Config,
	apiClient authorizationClient,
	hostname string,
	prepared AuthorizationState,
	log *slog.Logger,
	notify NoticeFunc,
	wait contextSleeper,
) error {
	retryDelay := time.Duration(0)
	for {
		authorization, err := apiClient.CreateDeviceAuthorization(ctx, client.DeviceAuthorizationParams{
			Hostname: hostname, InstallTicket: configuration.InstallationTicket,
			DeviceCode: prepared.DeviceCode, UserCode: prepared.UserCode,
		})
		if err != nil {
			if errors.Is(err, client.ErrRejected) {
				return fmt.Errorf("installation invitation was rejected; request a new private installation link: %w", err)
			}
			retryDelay = nextRetryDelay(retryDelay)
			log.Warn("could not create activation code; will retry", slog.String("error", err.Error()), slog.Duration("retryIn", retryDelay))
			if !wait(ctx, retryDelay) {
				return ctx.Err()
			}
			continue
		}
		if err := validateIssuedAuthorization(authorization); err != nil {
			return fmt.Errorf("activation server returned an invalid authorization: %w", err)
		}
		if authorization.DeviceCode != prepared.DeviceCode || authorization.UserCode != prepared.UserCode {
			return errors.New("activation server returned different authorization codes")
		}
		return completeAuthorization(ctx, configuration, apiClient, authorization, log, notify, wait)
	}
}

func completeAuthorization(
	ctx context.Context,
	configuration *config.Config,
	apiClient authorizationClient,
	authorization proto.DeviceAuthorizationResponse,
	log *slog.Logger,
	notify NoticeFunc,
	wait contextSleeper,
) error {
	if notify != nil {
		notify(Notice{UserCode: authorization.UserCode, ExpiresAt: authorization.ExpiresAt})
	}
	log.Info("agent activation is waiting for approval",
		slog.String("activationCode", MaskCode(authorization.UserCode)),
		slog.Time("expiresAt", authorization.ExpiresAt),
	)

	approved, expired, waitErr := waitForApproval(ctx, apiClient, authorization, wait)
	if waitErr != nil {
		return waitErr
	}
	if expired {
		return ErrActivationExpired
	}
	return persistApprovedAuthorization(configuration, apiClient, approved, log, nil)
}

func persistApprovedAuthorization(
	configuration *config.Config,
	apiClient authorizationClient,
	approved proto.DeviceAuthorizationTokenResponse,
	log *slog.Logger,
	store AuthorizationStore,
) error {
	writer, writesFinalACL := store.(approvedTokenWriter)
	var saveErr error
	if writesFinalACL {
		saveErr = writer.SaveApprovedToken(approved.Token)
	} else {
		saveErr = configuration.SaveToken(approved.Token)
	}
	if saveErr != nil {
		return fmt.Errorf("persist approved device token: %w", saveErr)
	}
	if !writesFinalACL {
		if protector, ok := store.(approvedTokenProtector); ok {
			if err := protector.ProtectApprovedToken(); err != nil {
				return fmt.Errorf("protect approved device token: %w", err)
			}
		}
	}
	apiClient.SetToken(approved.Token)
	if store != nil {
		if err := store.Clear(); err != nil {
			log.Warn("approved authorization state could not be cleared", slog.String("error", err.Error()))
		}
	}
	log.Info("agent activation approved", slog.String("agentId", approved.AgentID), slog.String("tokenPrefix", approved.TokenPrefix))
	return nil
}

func waitForApproval(
	ctx context.Context,
	apiClient authorizationClient,
	authorization proto.DeviceAuthorizationResponse,
	wait contextSleeper,
) (proto.DeviceAuthorizationTokenResponse, bool, error) {
	interval := max(time.Duration(authorization.IntervalSeconds)*time.Second, minimumPollInterval)
	firstPoll := true
	for {
		delay := interval
		if firstPoll && (authorization.AutoApproved || !time.Now().Before(authorization.ExpiresAt)) {
			delay = 0
		}
		firstPoll = false
		if !wait(ctx, delay) {
			return proto.DeviceAuthorizationTokenResponse{}, false, ctx.Err()
		}
		response, err := apiClient.PollDeviceAuthorization(ctx, authorization.DeviceCode)
		if err != nil {
			if errors.Is(err, client.ErrRejected) {
				return proto.DeviceAuthorizationTokenResponse{}, true, nil
			}
			if retryAfter := client.RetryAfter(err); retryAfter > interval {
				interval = retryAfter
			}
			continue
		}
		if response.Status == "pending" {
			continue
		}
		if response.Status == "denied" {
			return proto.DeviceAuthorizationTokenResponse{}, false, ErrActivationDenied
		}
		if response.Status != "approved" || response.AgentID == "" || response.Token == "" {
			return proto.DeviceAuthorizationTokenResponse{}, false, errors.New("activation server returned an incomplete approval")
		}
		return response, false, nil
	}
}

func nextRetryDelay(previous time.Duration) time.Duration {
	if previous <= 0 {
		return time.Second
	}
	return min(previous*2, maximumRetryDelay)
}

func sleepContext(ctx context.Context, duration time.Duration) bool {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

package deviceauth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/installtoken"
	"github.com/PrinterMS/printerms-agent/internal/proto"
)

const PublicActivationMaxWait = 7 * 24 * time.Hour

type Approval struct {
	AgentID          string
	OrganizationName string
	NetworkName      string
	NodeName         string
}

type PublicOptions struct {
	Hostname            string
	LocalSubnets        []string
	RequestedCIDRs      []string
	InstallToken        string
	InstallTokenRefused func(code string)
	Notify              NoticeFunc
	Approved            func(Approval)
	Store               AuthorizationStore
	MaxWait             time.Duration
	Wait                func(context.Context, time.Duration) bool
}

// ADR-0099
func ActivatePublic(
	ctx context.Context,
	configuration *config.Config,
	apiClient authorizationClient,
	log *slog.Logger,
	options PublicOptions,
) error {
	wait := contextSleeper(sleepContext)
	if options.Wait != nil {
		wait = options.Wait
	}
	return activatePublic(ctx, configuration, apiClient, log, options, wait, time.Now)
}

func activatePublic(
	ctx context.Context,
	configuration *config.Config,
	apiClient authorizationClient,
	log *slog.Logger,
	options PublicOptions,
	wait contextSleeper,
	now func() time.Time,
) error {
	if configuration.InstallationTicket != "" {
		return errors.New("public activation must not carry an invitation ticket")
	}
	maxWait := options.MaxWait
	if maxWait <= 0 {
		maxWait = PublicActivationMaxWait
	}
	started := now()
	store := options.Store
	clearStore := func() {
		if store != nil {
			_ = store.Clear()
		}
	}
	installToken := ""
	if strings.TrimSpace(options.InstallToken) != "" {
		parsed, err := installtoken.Parse(options.InstallToken)
		if err != nil {
			log.Warn("ignoring malformed install token; using the activation code")
			if options.InstallTokenRefused != nil {
				options.InstallTokenRefused("invalid_format")
			}
		} else {
			installToken = parsed
		}
	}
	for {
		token, err := configuration.TokenState()
		if err != nil {
			return err
		}
		if token != "" {
			apiClient.SetToken(token)
			clearStore()
			return nil
		}
		if err := configuration.EnsureDataDirWritable(); err != nil {
			return err
		}
		if now().Sub(started) >= maxWait {
			clearStore()
			return ErrActivationDormant
		}
		authorization, err := issuePublicAuthorization(ctx, apiClient, log, options, &installToken, store, wait)
		if err != nil {
			return err
		}
		if authorization.AutoApproved {
			log.Info("install link approved this agent; collecting its device token")
		} else {
			if options.Notify != nil {
				options.Notify(Notice{UserCode: authorization.UserCode, ExpiresAt: authorization.ExpiresAt})
			}
			log.Info("agent activation is waiting for approval",
				slog.String("activationCode", MaskCode(authorization.UserCode)), slog.Time("expiresAt", authorization.ExpiresAt))
		}

		approved, expired, err := waitForApproval(ctx, apiClient, authorization, wait)
		switch {
		case errors.Is(err, ErrActivationDenied):
			clearStore()
			log.Warn("agent activation was rejected by a PrinterMS user")
			return ErrActivationDenied
		case err != nil:
			return err
		case expired:
			clearStore()
			log.Info("activation code expired without approval; requesting a new code")
			continue
		}
		if err := persistApprovedAuthorization(configuration, apiClient, approved, log, store); err != nil {
			return err
		}
		if options.Approved != nil {
			options.Approved(Approval{
				AgentID: approved.AgentID, OrganizationName: approved.OrganizationName,
				NetworkName: approved.NetworkName, NodeName: approved.NodeName,
			})
		}
		return nil
	}
}

// ADR-0099
func issuePublicAuthorization(
	ctx context.Context,
	apiClient authorizationClient,
	log *slog.Logger,
	options PublicOptions,
	installToken *string,
	store AuthorizationStore,
	wait contextSleeper,
) (proto.DeviceAuthorizationResponse, error) {
	state, err := loadOrPreparePublicState(store)
	if err != nil {
		return proto.DeviceAuthorizationResponse{}, err
	}
	if state.isIssued() {
		if *installToken == "" || state.AutoApproved {
			return state.response(), nil
		}
		log.Info("install link provided; replacing the pending activation code",
			slog.String("installToken", installtoken.Hint(*installToken)))
		if state, err = preparePublicState(store); err != nil {
			return proto.DeviceAuthorizationResponse{}, err
		}
	}
	retryDelay := time.Duration(0)
	for {
		authorization, err := apiClient.CreateDeviceAuthorization(ctx, client.DeviceAuthorizationParams{
			Hostname: options.Hostname, DeviceCode: state.DeviceCode, UserCode: state.UserCode, InstallToken: *installToken,
			LocalSubnets: options.LocalSubnets, RequestedCIDRs: config.RequestableScanRanges(options.RequestedCIDRs),
		})
		if err == nil {
			if err := validateIssuedAuthorization(authorization); err != nil {
				return proto.DeviceAuthorizationResponse{}, fmt.Errorf("activation server returned an invalid authorization: %w", err)
			}
			if authorization.DeviceCode != state.DeviceCode || authorization.UserCode != state.UserCode {
				return proto.DeviceAuthorizationResponse{}, errors.New("activation server returned different authorization codes")
			}
			if store != nil {
				if err := store.Save(stateFromResponse(authorization)); err != nil {
					return proto.DeviceAuthorizationResponse{}, fmt.Errorf("preserve device authorization before approval: %w", err)
				}
			}
			return authorization, nil
		}
		if *installToken != "" && client.IsInstallLinkRefusal(err) {
			code := client.ProblemCode(err)
			log.Warn("install link refused; using the activation code instead",
				slog.String("installToken", installtoken.Hint(*installToken)), slog.String("reason", code))
			*installToken = ""
			if options.InstallTokenRefused != nil {
				options.InstallTokenRefused(code)
			}
			continue
		}
		retryDelay = nextRetryDelay(retryDelay)
		if retryAfter := client.RetryAfter(err); retryAfter > retryDelay {
			retryDelay = retryAfter
		}
		if errors.Is(err, client.ErrRejected) {
			log.Warn("activation request was refused; retrying with new codes", slog.String("error", err.Error()))
			if state, err = preparePublicState(store); err != nil {
				return proto.DeviceAuthorizationResponse{}, err
			}
		} else {
			log.Warn("could not create activation code; will retry", slog.String("error", err.Error()), slog.Duration("retryIn", retryDelay))
		}
		if !wait(ctx, retryDelay) {
			return proto.DeviceAuthorizationResponse{}, ctx.Err()
		}
	}
}

func loadOrPreparePublicState(store AuthorizationStore) (AuthorizationState, error) {
	if store == nil {
		return newPreparedAuthorizationState()
	}
	state, err := store.Load()
	switch {
	case err == nil:
		if validateAuthorizationState(state) == nil {
			return state, nil
		}
		_ = store.Clear()
	case !errors.Is(err, os.ErrNotExist):
		return AuthorizationState{}, fmt.Errorf("load preserved device authorization: %w", err)
	}
	return preparePublicState(store)
}

func preparePublicState(store AuthorizationStore) (AuthorizationState, error) {
	state, err := newPreparedAuthorizationState()
	if err != nil {
		return AuthorizationState{}, err
	}
	if store != nil {
		if err := store.Save(state); err != nil {
			return AuthorizationState{}, fmt.Errorf("preserve authorization codes before request: %w", err)
		}
	}
	return state, nil
}

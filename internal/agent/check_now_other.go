//go:build !windows

package agent

import "context"

func (a *Agent) checkNowLoop(context.Context) {}

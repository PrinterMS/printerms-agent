package agent

// ADR-0586
type discoveryObservation struct {
	window discoveryWindow
	state  string
}

func (a *Agent) startDiscoveryObservation(window discoveryWindow) {
	window.hosts = nil
	a.discoveryObservation.Store(&discoveryObservation{window: window, state: "running"})
}

func (a *Agent) finishDiscoveryObservation(window discoveryWindow, completed bool) {
	state := "partial"
	if completed && window.next == 0 {
		state = "complete"
	}
	window.hosts = nil
	a.discoveryObservation.Store(&discoveryObservation{window: window, state: state})
}

func (a *Agent) discoveryHealthState() string {
	if a.currentRole() == roleStandby {
		return "paused"
	}
	observation := a.discoveryObservation.Load()
	if observation == nil || !a.discoveryWindowStillOwned(observation.window) {
		return "pending"
	}
	return observation.state
}

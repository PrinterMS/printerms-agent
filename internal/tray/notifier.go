package tray

import (
	"fmt"
	"time"
)

// ADR-0120
const stoppedHold = 2 * time.Minute

type Notice struct {
	Title, Body string
	Level       Level
}

type Notifier struct {
	presenter   Presenter
	initialized bool
	current     Condition
	since       time.Time
	announced   Condition
	version     string
}

func NewNotifier(presenter Presenter) *Notifier {
	return &Notifier{presenter: presenter}
}

// ADR-0120
func (n *Notifier) Observe(snapshot Snapshot) (Notice, bool) {
	condition := Evaluate(snapshot)
	version := ""
	if snapshot.Status != nil {
		version = snapshot.Status.AgentVersion
	}
	if !n.initialized {
		n.initialized, n.current, n.since, n.announced, n.version = true, condition, snapshot.Now, condition, version
		return Notice{}, false
	}
	if condition != n.current {
		n.current, n.since = condition, snapshot.Now
	}
	updated := version != "" && n.version != "" && version != n.version
	if version != "" && (n.version == "" || condition.healthy()) {
		n.version = version
	}
	if condition != n.announced && !condition.passing() && snapshot.Now.Sub(n.since) >= hold(condition) {
		previous := n.announced
		n.announced = condition
		if notice, ok := n.transition(previous, condition); ok && (!updated || !condition.healthy()) {
			return notice, true
		}
	}
	if updated && condition.healthy() {
		text := n.presenter.text
		return Notice{Title: text.NoticeUpdatedTitle, Body: fmt.Sprintf(text.NoticeUpdatedBody, version), Level: LevelOK}, true
	}
	return Notice{}, false
}

func (n *Notifier) transition(from, to Condition) (Notice, bool) {
	text := n.presenter.text
	switch {
	case to == ConditionStopped && from != ConditionNotInstalled && from != ConditionUnknown:
		return Notice{Title: text.NoticeStoppedTitle, Body: text.NoticeStoppedBody, Level: LevelError}, true
	case to == ConditionDisconnected && from.healthy():
		return Notice{Title: text.NoticeDisconnectedTitle, Body: text.NoticeDisconnectedBody, Level: LevelWarning}, true
	case to == ConditionUnauthorized:
		return Notice{Title: text.NoticeUnauthorizedTitle, Body: text.NoticeUnauthorizedBody, Level: LevelError}, true
	case from == ConditionStandby && to == ConditionActive:
		return Notice{Title: text.NoticePromotedTitle, Body: text.NoticePromotedBody, Level: LevelOK}, true
	case to.healthy() && (from == ConditionDisconnected || from == ConditionStopped || from == ConditionUnauthorized):
		return Notice{Title: text.NoticeRestoredTitle, Body: text.NoticeRestoredBody, Level: LevelOK}, true
	}
	return Notice{}, false
}

func hold(condition Condition) time.Duration {
	if condition == ConditionStopped {
		return stoppedHold
	}
	return 0
}

func (condition Condition) passing() bool {
	return condition == ConditionStarting || condition == ConditionConnecting || condition == ConditionNoStatus
}

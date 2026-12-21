package commanddelivery

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"sync"

	"github.com/PrinterMS/printerms-agent/internal/atomicfile"
)

const (
	CommandSweep        = "sweep"
	CommandPollCounters = "poll_counters"
	CommandPollSupplies = "poll_supplies"
	CommandPollStatus   = "poll_status"
)

func IsKnown(command string) bool {
	switch command {
	case CommandSweep, CommandPollCounters, CommandPollSupplies, CommandPollStatus:
		return true
	}
	return false
}

type Delivery struct {
	ID       string   `json:"id"`
	Commands []string `json:"commands"`
}

type state struct {
	Delivery Delivery `json:"delivery"`
	Pending  []string `json:"pending"`
}

type Inbox struct {
	mu     sync.Mutex
	path   string
	loaded bool
	state  state
}

func New(path string) *Inbox { return &Inbox{path: path} }

func Validate(delivery Delivery) error {
	_, err := hex.DecodeString(delivery.ID)
	if len(delivery.ID) != 32 || err != nil || len(delivery.Commands) == 0 || len(delivery.Commands) > 4 {
		return errors.New("invalid command delivery")
	}
	seen := map[string]bool{}
	for _, command := range delivery.Commands {
		if seen[command] || !IsKnown(command) {
			return errors.New("invalid or duplicate command")
		}
		seen[command] = true
	}
	return nil
}

func (i *Inbox) load() error {
	if i.loaded {
		return nil
	}
	raw, err := atomicfile.ReadBounded(i.path, 2048)
	if errors.Is(err, os.ErrNotExist) {
		i.loaded = true
		return nil
	}
	if err != nil {
		return err
	}
	var saved state
	if err = json.Unmarshal(raw, &saved); err != nil {
		return err
	}
	if err = Validate(saved.Delivery); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, command := range saved.Pending {
		if seen[command] || !slices.Contains(saved.Delivery.Commands, command) {
			return errors.New("invalid pending command")
		}
		seen[command] = true
	}
	i.state, i.loaded = saved, true
	return nil
}

func (i *Inbox) save(next state) error {
	raw, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if err = atomicfile.WritePrivate(i.path, raw); err != nil {
		return err
	}
	i.state = next
	return nil
}

// ADR-0076
func (i *Inbox) Accept(delivery Delivery) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	if err := Validate(delivery); err != nil {
		return err
	}
	if err := i.load(); err != nil {
		return err
	}
	if i.state.Delivery.ID == delivery.ID {
		if !slices.Equal(i.state.Delivery.Commands, delivery.Commands) {
			return errors.New("delivery changed during retry")
		}
		return nil
	}
	delivery.Commands = slices.Clone(delivery.Commands)
	return i.save(state{Delivery: delivery, Pending: slices.Clone(delivery.Commands)})
}

func (i *Inbox) Pending() (string, []string, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if err := i.load(); err != nil {
		return "", nil, err
	}
	return i.state.Delivery.ID, slices.Clone(i.state.Pending), nil
}

// ADR-0076
func (i *Inbox) Complete(id, command string) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	if err := i.load(); err != nil {
		return err
	}
	if i.state.Delivery.ID != id {
		return errors.New("command delivery changed")
	}
	next := i.state
	next.Pending = slices.DeleteFunc(slices.Clone(next.Pending), func(value string) bool { return value == command })
	return i.save(next)
}

func (i *Inbox) Ack() string {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.load() != nil || len(i.state.Pending) != 0 {
		return ""
	}
	return i.state.Delivery.ID
}

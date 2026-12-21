package ledger

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/atomicfile"
)

const (
	StateOn       = "on"
	StateOff      = "off"
	StateDegraded = "degraded"

	PhaseRequest = "request"
	PhaseResult  = "result"

	Redacted     = "[redacted]"
	filePrefix   = "outbound-"
	openSuffix   = ".jsonl"
	closedSuffix = ".jsonl.gz"
	nameLayout   = "20060102T150405.000000000Z"
	tempPrefix   = ".ledger-"
	minPartBytes = 1 << 20
	maxErrorText = 512
)

var ErrUnavailable = errors.New("the outbound ledger is required and cannot record this request")

var secretFields = []string{"install_ticket", "install_token", "device_code", "user_code", "token"}

const enrollPath = "/api/v1/dca/enroll"

type Options struct {
	Dir      string
	Enabled  bool
	Required bool
	MaxBytes int64
	MaxAge   time.Duration
	Now      func() time.Time
}

type Entry struct {
	Seq    uint64          `json:"seq"`
	At     string          `json:"at"`
	Phase  string          `json:"phase"`
	Method string          `json:"method,omitempty"`
	Path   string          `json:"path,omitempty"`
	Bytes  int             `json:"bytes,omitempty"`
	SHA256 string          `json:"sha256,omitempty"`
	Body   json.RawMessage `json:"body,omitempty"`
	Status int             `json:"status,omitempty"`
	Error  string          `json:"error,omitempty"`
}

// ADR-0647
type Ledger struct {
	mu     sync.Mutex
	opts   Options
	file   *os.File
	name   string
	day    string
	size   int64
	seq    uint64
	failed bool
}

func Open(opts Options) *Ledger {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	l := &Ledger{opts: opts}
	if !opts.Enabled {
		return l
	}
	if err := os.MkdirAll(opts.Dir, 0o700); err != nil {
		l.failed = true
		return l
	}
	l.maintain(opts.Now())
	return l
}

func (l *Ledger) State() string {
	if l == nil || !l.opts.Enabled {
		return StateOff
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failed {
		return StateDegraded
	}
	return StateOn
}

// ADR-0647
func (l *Ledger) Record(method, path string, body []byte) (func(status int, err error), error) {
	if l == nil || !l.opts.Enabled {
		return func(int, error) {}, nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seq++
	seq := l.seq
	entry := Entry{Seq: seq, Phase: PhaseRequest, Method: method, Path: path, Bytes: len(body)}
	if len(body) > 0 {
		sum := sha256.Sum256(body)
		entry.SHA256 = hex.EncodeToString(sum[:])
		entry.Body = RedactBody(path, body)
	}
	if err := l.append(entry); err != nil {
		l.failed = true
		if l.opts.Required {
			return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
		}
		return func(int, error) {}, nil
	}
	l.failed = false
	return func(status int, err error) { l.result(seq, status, err) }, nil
}

func (l *Ledger) result(seq uint64, status int, err error) {
	entry := Entry{Seq: seq, Phase: PhaseResult, Status: status}
	if err != nil {
		entry.Error = err.Error()
		if len(entry.Error) > maxErrorText {
			entry.Error = entry.Error[:maxErrorText]
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.append(entry) != nil {
		l.failed = true
	}
}

func (l *Ledger) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return nil
	}
	err := l.file.Close()
	l.file = nil
	return err
}

// ADR-0647
func RedactBody(path string, body []byte) json.RawMessage {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		if json.Valid(body) {
			return json.RawMessage(bytes.TrimSpace(body))
		}
		return nil
	}
	changed := false
	for key := range fields {
		if slices.Contains(secretFields, key) || (key == "code" && path == enrollPath) {
			fields[key] = json.RawMessage(`"` + Redacted + `"`)
			changed = true
		}
	}
	if !changed {
		return json.RawMessage(bytes.TrimSpace(body))
	}
	out, err := json.Marshal(fields)
	if err != nil {
		return nil
	}
	return out
}

func (l *Ledger) append(entry Entry) error {
	now := l.opts.Now().UTC()
	entry.At = now.Format(time.RFC3339Nano)
	line, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	if err := l.rotate(now, int64(len(line))); err != nil {
		return err
	}
	if _, err := l.file.Write(line); err != nil {
		return err
	}
	l.size += int64(len(line))
	return l.file.Sync()
}

func (l *Ledger) partBytes() int64 {
	return max(l.opts.MaxBytes/8, minPartBytes)
}

func (l *Ledger) rotate(now time.Time, next int64) error {
	day := now.Format("20060102")
	if l.file != nil && l.day == day && l.size+next <= l.partBytes() {
		return nil
	}
	if l.file != nil {
		_ = l.file.Close()
		l.file, l.name = nil, ""
	}
	l.maintain(now)
	name := filePrefix + now.Format(nameLayout) + openSuffix
	file, err := atomicfile.CreatePrivateExclusiveReadable(filepath.Join(l.opts.Dir, name))
	if err != nil {
		return err
	}
	l.file, l.name, l.day, l.size = file, name, day, 0
	return nil
}

type part struct {
	name string
	at   time.Time
	size int64
}

func (l *Ledger) maintain(now time.Time) {
	entries, err := os.ReadDir(l.opts.Dir)
	if err != nil {
		l.failed = true
		return
	}
	var parts []part
	var total int64
	today := now.UTC().Format("20060102")
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, tempPrefix) && !entry.IsDir() {
			_ = os.Remove(filepath.Join(l.opts.Dir, name))
			continue
		}
		stamp, open := partStamp(name)
		if stamp.IsZero() || entry.IsDir() {
			continue
		}
		if open && name != l.name && stamp.Format("20060102") < today {
			if closed, err := l.compress(name); err == nil {
				name = closed
			}
		}
		info, err := os.Stat(filepath.Join(l.opts.Dir, name))
		if err != nil {
			continue
		}
		parts = append(parts, part{name: name, at: stamp, size: info.Size()})
		total += info.Size()
	}
	slices.SortFunc(parts, func(a, b part) int { return a.at.Compare(b.at) })
	for _, p := range parts {
		expired := l.opts.MaxAge > 0 && now.Sub(p.at) > l.opts.MaxAge
		oversize := l.opts.MaxBytes > 0 && total > l.opts.MaxBytes
		if (!expired && !oversize) || p.name == l.name {
			continue
		}
		if os.Remove(filepath.Join(l.opts.Dir, p.name)) == nil {
			total -= p.size
		}
	}
}

func partStamp(name string) (time.Time, bool) {
	stamp, ok := strings.CutPrefix(name, filePrefix)
	if !ok {
		return time.Time{}, false
	}
	stamp, open := strings.CutSuffix(stamp, openSuffix)
	if !open {
		if stamp, ok = strings.CutSuffix(stamp, closedSuffix); !ok {
			return time.Time{}, false
		}
	}
	at, err := time.Parse(nameLayout, stamp)
	if err != nil {
		return time.Time{}, false
	}
	return at, open
}

func (l *Ledger) compress(name string) (string, error) {
	source := filepath.Join(l.opts.Dir, name)
	in, err := os.Open(source) //nolint:gosec // a ledger part inside the agent's own data directory
	if err != nil {
		return "", err
	}
	defer func() { _ = in.Close() }()
	out, err := atomicfile.CreatePrivateTemp(l.opts.Dir, tempPrefix)
	if err != nil {
		return "", err
	}
	zw := gzip.NewWriter(out)
	_, copyErr := io.Copy(zw, in)
	closeErr := errors.Join(copyErr, zw.Close(), out.Sync(), out.Close())
	closed := strings.TrimSuffix(name, openSuffix) + closedSuffix
	if closeErr == nil {
		closeErr = os.Rename(out.Name(), filepath.Join(l.opts.Dir, closed))
	}
	if closeErr != nil {
		_ = os.Remove(out.Name())
		return "", closeErr
	}
	_ = in.Close()
	return closed, os.Remove(source)
}

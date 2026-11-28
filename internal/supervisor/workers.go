package supervisor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/TheAlsaadi/SoireeHost/internal/audit"
	"github.com/TheAlsaadi/SoireeHost/internal/ipc"
)

// Worker states as status.get reports them.
const (
	StateStarting = "starting"
	StateRunning  = "running"
	StateDown     = "down"
	StateStopped  = "stopped"
)

// errWorkerDown means the worker is not connected; a saved change applies
// when it next connects.
var errWorkerDown = errors.New("worker is not running")

// stableRun is how long a worker must stay connected before its restart
// delay goes back to one second (ADR-0006: 1, 2, 4 ... 60 s). Resetting on
// hello let a worker that connects and then dies restart every second for
// ever (review finding R-24).
const stableRun = time.Minute

// stopSendTimeout bounds the wait to hand a worker its stop message.
const stopSendTimeout = 2 * time.Second

// loadError means a load did not take effect: the worker refused it
// (refused), or it went away or did not answer in time while loading. A
// change that ends in any of these is undone (S-41, review finding R-22);
// at reconnect only a refusal makes the supervisor roll back.
type loadError struct {
	reason  string // the supervisor's own sentence
	detail  string // the worker's cleaned detail, if any (DR-6)
	refused bool
	// timedOut is set when the worker did not answer in time: it may still
	// be stuck in the load, and nothing short of a restart frees it
	timedOut bool
}

func (e *loadError) Error() string { return e.reason }

// withDetail attaches the worker's own detail to an error for the control
// panel, which shows it apart from the message (DR-6).
func (e *loadError) withDetail(ie *ipc.Error) *ipc.Error {
	ie.WorkerDetail = e.detail
	return ie
}

// workerMgr starts one worker service, waits for it on its pipe, feeds it
// loads and restarts it when it goes away.
type workerMgr struct {
	sup     *Supervisor
	role    string
	service string
	sid     string

	mu       sync.Mutex
	conn     *ipc.WorkerConn
	state    string
	since    time.Time
	lastErr  string
	lastDet  string // the worker's cleaned detail for lastErr (DR-6)
	restarts int
	// restartTimes are the latest restarts, newest last, for Doctor
	restartTimes []time.Time
	pending      map[uint64]chan reply
	nextLoad     uint64
}

// reply is a worker's answer to a load or a scan: its message, or why there
// is none.
type reply struct {
	msg ipc.WorkerMsg
	err error
}

func newWorkerMgr(s *Supervisor, role, service, sid string) *workerMgr {
	return &workerMgr{sup: s, role: role, service: service, sid: sid, state: StateStopped, since: time.Now(), pending: map[uint64]chan reply{}}
}

func (w *workerMgr) setState(state, lastErr string) { w.setStateDetail(state, lastErr, "") }

// setStateDetail records a state and, with a new last error, the worker's
// own cleaned detail for it (DR-6).
func (w *workerMgr) setStateDetail(state, lastErr, detail string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.state, w.since = state, time.Now()
	if lastErr != "" {
		w.lastErr, w.lastDet = lastErr, detail
	}
}

// setProblem records a problem without touching the state, which serve owns:
// a report that arrives after the worker went down must not show it running
// (code review CR-2, review finding GO-3).
func (w *workerMgr) setProblem(lastErr string, detail ...string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.lastErr, w.lastDet = lastErr, ""
	if len(detail) > 0 {
		w.lastDet = detail[0]
	}
}

// maxRestartTimes is how many restart times a worker keeps: enough to tell
// more than doctorRestartsPerHour.
const maxRestartTimes = 16

// restartsSince counts the restarts after t, up to maxRestartTimes.
func (w *workerMgr) restartsSince(t time.Time) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := 0
	for _, at := range w.restartTimes {
		if at.After(t) {
			n++
		}
	}
	return n
}

func (w *workerMgr) status() ipc.WorkerStatus {
	w.mu.Lock()
	defer w.mu.Unlock()
	return ipc.WorkerStatus{Role: w.role, State: w.state, Since: w.since, LastError: w.lastErr, LastErrorDetail: w.lastDet, Restarts: w.restarts}
}

// run keeps the worker going until ctx ends, then stops it.
func (w *workerMgr) run(ctx context.Context, ln net.Listener) {
	accepted := make(chan net.Conn)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				close(accepted)
				return
			}
			select {
			case accepted <- c:
			case <-ctx.Done():
				_ = c.Close()
			}
		}
	}()
	defer func() {
		_ = ln.Close()
		w.stop()
		w.setState(StateStopped, "")
	}()

	backoff := time.Second
	for ctx.Err() == nil {
		w.setState(StateStarting, "")
		if err := w.sup.opts.Services.Start(w.service); err != nil {
			w.setState(StateDown, "could not start the service: "+err.Error())
		} else if c, ok := w.await(ctx, accepted); ok {
			began := time.Now()
			w.serve(ctx, c)
			if time.Since(began) >= stableRun {
				backoff = time.Second
			}
		}
		if ctx.Err() != nil {
			return
		}
		w.mu.Lock()
		w.restarts++
		n := w.restarts
		w.restartTimes = append(w.restartTimes, time.Now())
		if len(w.restartTimes) > maxRestartTimes {
			w.restartTimes = w.restartTimes[1:]
		}
		w.mu.Unlock()
		// Restarts go to the audit log (the supervisor cannot write the
		// worker's own log folder). The worker's reason is left out: it is
		// the worker's text, and the tunnel's could echo its token (R-21).
		// Once the delay is at its cap, only every 60th restart (about one
		// an hour) is recorded, so a worker that can never start does not
		// grow the audit log without bound; the count shows the gap.
		if backoff < time.Minute || n%60 == 0 {
			_ = w.sup.record(audit.System, audit.WorkerRestart, map[string]string{
				"role": w.role, "restarts": strconv.Itoa(n), "delay": backoff.String()})
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, time.Minute)
	}
}

// await waits for the started worker to connect and say hello, and checks
// that the client is the worker's own service account.
func (w *workerMgr) await(ctx context.Context, accepted <-chan net.Conn) (*ipc.WorkerConn, bool) {
	timer := time.NewTimer(w.sup.opts.WorkerStartTimeout)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return nil, false
	case <-timer.C:
		w.setState(StateDown, "the worker did not connect in time")
		return nil, false
	case c, ok := <-accepted:
		if !ok {
			return nil, false
		}
		wc := ipc.NewWorkerConn(c, w.role)
		_ = c.SetReadDeadline(time.Now().Add(w.sup.opts.WorkerStartTimeout))
		hello, err := wc.Recv()
		_ = c.SetReadDeadline(time.Time{})
		if err != nil || hello.Type != ipc.MsgHello || hello.Role != w.role {
			_ = wc.Close()
			w.setState(StateDown, "the worker did not introduce itself correctly")
			return nil, false
		}
		caller, err := wc.Caller()
		if err != nil || caller.SID != w.sid {
			_ = wc.Close()
			w.setState(StateDown, "a process that is not the worker's service account connected to its pipe")
			return nil, false
		}
		return wc, true
	}
}

// serve hands the connected worker its current load, then relays results
// until the pipe closes.
func (w *workerMgr) serve(ctx context.Context, wc *ipc.WorkerConn) {
	w.mu.Lock()
	w.conn = wc
	w.mu.Unlock()
	w.setState(StateRunning, "")

	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			m, err := wc.Recv()
			if err != nil {
				return
			}
			if m.Type == ipc.MsgStatus {
				// only the tunnel pipe can carry one (SE-21)
				w.sup.tunnelReport(*m.Report)
				continue
			}
			w.mu.Lock()
			ch := w.pending[m.Revision]
			delete(w.pending, m.Revision)
			w.mu.Unlock()
			if ch == nil {
				continue
			}
			if m.Type == ipc.MsgFailed {
				le := &loadError{reason: ipc.FailureSentence(m.Code), detail: ipc.CleanDetail(m.Reason), refused: true}
				if w.role == ipc.RoleTunnel {
					// R-21: no text from the tunnel side reaches anyone
					le.reason, le.detail = tunnelRefusedReason, ""
				}
				ch <- reply{err: le}
			} else {
				ch <- reply{msg: m}
			}
		}
	}()
	go w.sup.workerConnected(ctx, w.role)

	select {
	case <-ctx.Done():
		// ADR-0006 lifecycle: the worker is told to stop before its pipe
		// closes (R-24); the close alone would also end it.
		_ = wc.Conn().SetWriteDeadline(time.Now().Add(stopSendTimeout))
		_ = wc.Send(ipc.WorkerMsg{Type: ipc.MsgStop})
	case <-done:
		w.setState(StateDown, "the worker stopped")
	}
	// A load still waiting when the worker goes away counts as refused, so
	// the change is undone (R-22); when the supervisor itself is stopping,
	// it applies at the next start instead.
	lost := error(&loadError{reason: "the " + w.role + " worker stopped while applying the change"})
	if ctx.Err() != nil {
		lost = errWorkerDown
	}
	w.mu.Lock()
	w.conn = nil
	for rev, ch := range w.pending {
		ch <- reply{err: lost}
		delete(w.pending, rev)
	}
	w.mu.Unlock()
	_ = wc.Close()
	// the reader has stopped once the pipe is closed, so no report can
	// arrive after the tunnel state is cleared
	<-done
	if w.role == ipc.RoleTunnel {
		w.sup.tunnelGone()
	}
}

// load sends one load and waits for the worker's answer, which must be
// loaded or failed (review finding SE-31: anything else is a protocol
// error, never a success).
func (w *workerMgr) load(m ipc.WorkerMsg) error {
	r, err := w.request(m, w.sup.opts.LoadTimeout)
	if err != nil {
		return err
	}
	if r.Type != ipc.MsgLoaded {
		return &loadError{reason: fmt.Sprintf("the %s worker answered a load with %s", w.role, r.Type)}
	}
	return nil
}

// errScanFailed wraps the web worker's reason for a scan it could not run.
var errScanFailed = errors.New("the folder could not be checked")

// scan asks the web worker to run the exposure check on a folder.
func (w *workerMgr) scan(req ipc.ScanRequest, timeout time.Duration) (*ipc.WorkerMsg, error) {
	r, err := w.request(ipc.WorkerMsg{Type: ipc.MsgScan, Scan: &req}, timeout)
	if le, ok := errors.AsType[*loadError](err); ok {
		return nil, fmt.Errorf("%w: %w", errScanFailed, le)
	}
	if err != nil {
		return nil, err
	}
	if r.Type != ipc.MsgScanned || r.Exposure == nil {
		return nil, fmt.Errorf("%w: the web worker answered with %s", errScanFailed, r.Type)
	}
	return &r, nil
}

// request sends one message that expects an answer and waits for it.
// Revision numbers on the wire are per-request sequence numbers, so two
// loads of the same config revision never collide.
func (w *workerMgr) request(m ipc.WorkerMsg, timeout time.Duration) (ipc.WorkerMsg, error) {
	w.mu.Lock()
	if w.conn == nil {
		w.mu.Unlock()
		return ipc.WorkerMsg{}, errWorkerDown
	}
	w.nextLoad++
	m.Revision = w.nextLoad
	ch := make(chan reply, 1)
	w.pending[m.Revision] = ch
	conn := w.conn
	w.mu.Unlock()

	if err := conn.Send(m); err != nil {
		w.mu.Lock()
		delete(w.pending, m.Revision)
		w.mu.Unlock()
		return ipc.WorkerMsg{}, fmt.Errorf("sending to the %s worker: %w", w.role, err)
	}
	select {
	case r := <-ch:
		return r.msg, r.err
	case <-time.After(timeout):
		w.mu.Lock()
		delete(w.pending, m.Revision)
		w.mu.Unlock()
		// counted as refused, so the change is undone (R-22); the worker
		// handles messages in order, so a restore sent next lands after it
		return ipc.WorkerMsg{}, &loadError{reason: fmt.Sprintf("the %s worker did not answer in time", w.role), timedOut: true}
	}
}

// stop asks the worker to stop and stops its service.
func (w *workerMgr) stop() {
	w.mu.Lock()
	conn := w.conn
	w.mu.Unlock()
	if conn != nil {
		_ = conn.Send(ipc.WorkerMsg{Type: ipc.MsgStop})
	}
	_ = w.sup.opts.Services.Stop(w.service)
}

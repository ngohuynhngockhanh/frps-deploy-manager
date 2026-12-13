package httpapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/auth"
	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/remote"
	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/store"
)

type deployStep struct {
	Phase  string
	OK     bool
	Detail string
}

type deployResult struct {
	JobID     string
	Streaming bool
	Running   bool
	Done      bool
	Steps     []deployStep
	Err       string
	BusyMsg   string
	Server    store.Server
}

type deploySnapshot struct {
	JobID   string
	Running bool
	Done    bool
	Steps   []deployStep
	Err     string
	Server  store.Server
}

type deployJob struct {
	ID       string
	ServerID int64
	Actor    string

	mu        sync.Mutex
	running   bool
	done      bool
	steps     []deployStep
	errMsg    string
	server    store.Server
	finished  time.Time
	listeners map[chan deploySnapshot]struct{}
}

func newDeployJob(serverID int64, actor string, initial store.Server) *deployJob {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return &deployJob{
		ID:        hex.EncodeToString(b),
		ServerID:  serverID,
		Actor:     actor,
		running:   true,
		server:    initial,
		listeners: make(map[chan deploySnapshot]struct{}),
	}
}

func (j *deployJob) snapshotLocked() deploySnapshot {
	stepsCopy := make([]deployStep, len(j.steps))
	copy(stepsCopy, j.steps)
	return deploySnapshot{
		JobID:   j.ID,
		Running: j.running,
		Done:    j.done,
		Steps:   stepsCopy,
		Err:     j.errMsg,
		Server:  j.server,
	}
}

func (j *deployJob) snapshot() deploySnapshot {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.snapshotLocked()
}

func (j *deployJob) appendStep(phase string, ok bool, detail string) {
	j.mu.Lock()
	j.steps = append(j.steps, deployStep{Phase: phase, OK: ok, Detail: detail})
	snap := j.snapshotLocked()
	subs := make([]chan deploySnapshot, 0, len(j.listeners))
	for ch := range j.listeners {
		subs = append(subs, ch)
	}
	j.mu.Unlock()
	broadcastSnap(subs, snap)
}

func (j *deployJob) finish(srv store.Server, err error) {
	j.mu.Lock()
	j.running = false
	j.done = true
	j.finished = time.Now()
	j.server = srv
	if err != nil {
		if errors.Is(err, remote.ErrServerBusy) {
			j.errMsg = "Máy chủ đang thực hiện thao tác khác. Vui lòng thử lại sau."
		} else {
			j.errMsg = err.Error()
		}
	}
	snap := j.snapshotLocked()
	subs := make([]chan deploySnapshot, 0, len(j.listeners))
	for ch := range j.listeners {
		subs = append(subs, ch)
	}
	j.mu.Unlock()
	broadcastSnap(subs, snap)
}

func (j *deployJob) subscribe() (deploySnapshot, <-chan deploySnapshot, func()) {
	ch := make(chan deploySnapshot, 16)
	j.mu.Lock()
	snap := j.snapshotLocked()
	if !j.done {
		j.listeners[ch] = struct{}{}
	}
	j.mu.Unlock()
	unsub := func() {
		j.mu.Lock()
		delete(j.listeners, ch)
		j.mu.Unlock()
	}
	return snap, ch, unsub
}

func broadcastSnap(subs []chan deploySnapshot, snap deploySnapshot) {
	for _, ch := range subs {
		select {
		case ch <- snap:
		default:
			// Drop oldest queued snapshot and push latest so slow consumers never block Provision.
			select {
			case <-ch:
			default:
			}
			select {
			case ch <- snap:
			default:
			}
		}
	}
}

type deployRegistry struct {
	mu     sync.Mutex
	byID   map[string]*deployJob
	active map[int64]*deployJob
}

func newDeployRegistry() *deployRegistry {
	return &deployRegistry{
		byID:   make(map[string]*deployJob),
		active: make(map[int64]*deployJob),
	}
}

func (r *deployRegistry) start(s store.Server, actor string) (*deployJob, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pruneLocked(time.Now())
	if cur, busy := r.active[s.ID]; busy && cur.snapshot().Running {
		return cur, false
	}
	j := newDeployJob(s.ID, actor, s)
	r.byID[j.ID] = j
	r.active[s.ID] = j
	return j, true
}

func (r *deployRegistry) finish(j *deployJob) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if cur, ok := r.active[j.ServerID]; ok && cur.ID == j.ID {
		delete(r.active, j.ServerID)
	}
}

func (r *deployRegistry) get(jobID string) *deployJob {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.byID[jobID]
}

func (r *deployRegistry) activeFor(serverID int64) *deployJob {
	r.mu.Lock()
	defer r.mu.Unlock()
	j := r.active[serverID]
	if j != nil && j.snapshot().Running {
		return j
	}
	return nil
}

func (r *deployRegistry) pruneLocked(now time.Time) {
	for id, j := range r.byID {
		j.mu.Lock()
		done := j.done
		fin := j.finished
		j.mu.Unlock()
		if done && now.Sub(fin) > 15*time.Minute {
			delete(r.byID, id)
		}
	}
}

func (d Deps) activeDeployJob(serverID int64) *deployJob {
	if d.deployJobs == nil {
		return nil
	}
	return d.deployJobs.activeFor(serverID)
}

// deploy starts a detached background Provision job and returns the SSE-wired
// _deploy.html partial (or HTTP 409 when a deploy is already active).
func (d Deps) deploy(w http.ResponseWriter, r *http.Request) {
	s, ok := d.lookupServer(w, r)
	if !ok {
		return
	}
	if d.deployJobs == nil {
		http.Error(w, "deploy registry unavailable", http.StatusInternalServerError)
		return
	}

	actor := auth.CurrentUser(r)
	job, started := d.deployJobs.start(s, actor)
	if !started {
		snap := job.snapshot()
		w.WriteHeader(http.StatusConflict)
		_ = d.Render.RenderPartial(w, "_deploy.html", deployResult{
			JobID:     job.ID,
			Streaming: true,
			Running:   true,
			Steps:     snap.Steps,
			BusyMsg:   "Máy chủ đang có tiến trình triển khai đang chạy nền. Đang nối lại luồng trực tiếp…",
			Server:    s,
		})
		return
	}

	// Run Provision detached from the HTTP request context so page reload does not cancel deployment.
	go func(srv store.Server, act string, j *deployJob) {
		defer d.deployJobs.finish(j)
		updated, err := d.Deployer.Provision(srv, act, func(phase string, ok bool, detail string) {
			j.appendStep(phase, ok, detail)
		})
		j.finish(updated, err)
	}(s, actor, job)

	_ = d.Render.RenderPartial(w, "_deploy.html", deployResult{
		JobID:     job.ID,
		Streaming: true,
		Running:   true,
		Server:    s,
	})
}

// deployStream streams live deploy steps as Server-Sent Events and always emits
// `event: done` on completion/error so htmx's sse.js stops reconnecting.
func (d Deps) deployStream(w http.ResponseWriter, r *http.Request) {
	s, ok := d.lookupServer(w, r)
	if !ok {
		return
	}
	if d.deployJobs == nil {
		http.NotFound(w, r)
		return
	}
	jobID := strings.TrimSpace(r.URL.Query().Get("job"))
	var job *deployJob
	if jobID != "" {
		job = d.deployJobs.get(jobID)
	} else {
		job = d.deployJobs.activeFor(s.ID)
	}
	if job == nil || job.ServerID != s.ID {
		http.NotFound(w, r)
		return
	}

	// Clear per-request write deadline on SSE stream while keeping http.Server timeouts.
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	snap, ch, unsub := job.subscribe()
	defer unsub()

	sendStep := func(sn deploySnapshot) bool {
		html, err := d.renderDeployStepsHTML(sn)
		if err != nil {
			return false
		}
		if _, err := fmt.Fprint(w, "event: step\n"); err != nil {
			return false
		}
		for _, line := range strings.Split(strings.TrimRight(html, "\n"), "\n") {
			if _, err := fmt.Fprintf(w, "data: %s\n", line); err != nil {
				return false
			}
		}
		if _, err := fmt.Fprint(w, "\n"); err != nil {
			return false
		}
		_ = rc.Flush()
		return true
	}

	sendDone := func() {
		_, _ = fmt.Fprint(w, "event: done\ndata: done\n\n")
		_ = rc.Flush()
	}

	// Replay current buffered steps immediately.
	if !sendStep(snap) {
		return
	}
	if snap.Done {
		sendDone()
		return
	}

	keepalive := time.NewTicker(15 * time.Second)
	defer keepalive.Stop()

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case <-keepalive.C:
			if _, err := fmt.Fprint(w, ": ping\n\n"); err != nil {
				return
			}
			_ = rc.Flush()
		case nextSnap, open := <-ch:
			if !open {
				sendDone()
				return
			}
			if !sendStep(nextSnap) {
				return
			}
			if nextSnap.Done {
				sendDone()
				return
			}
		}
	}
}

func (d Deps) renderDeployStepsHTML(snap deploySnapshot) (string, error) {
	var buf bytes.Buffer
	res := deployResult{
		JobID:     snap.JobID,
		Streaming: false,
		Running:   snap.Running,
		Done:      snap.Done,
		Steps:     snap.Steps,
		Err:       snap.Err,
		Server:    snap.Server,
	}
	if err := d.Render.RenderPartialTo(&buf, "_deploy.html", res); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// Keep context package referenced cleanly for future cancellation hooks.
var _ = context.Background

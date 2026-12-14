package ssh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	xssh "golang.org/x/crypto/ssh"
)

const (
	// DefaultRunTimeout bounds remote commands invoked via Run/MustRun/Out.
	DefaultRunTimeout = 2 * time.Minute
	maxOutputBytes    = 1 << 20 // 1 MiB cap per stream
)

// Result is the outcome of a remote command.
type Result struct {
	Stdout string
	Exit   int
	Stderr string
}

// ShellQuote wraps s in POSIX single quotes, escaping embedded single quotes.
func ShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if rem := b.limit - b.buf.Len(); rem > 0 {
		if len(p) > rem {
			b.buf.Write(p[:rem])
		} else {
			b.buf.Write(p)
		}
	}
	return len(p), nil
}

// Run executes cmd with DefaultRunTimeout and captures stdout/stderr/exit code.
// A non-zero exit is reported via Result.Exit (not as an error); transport and
// timeout errors are returned.
func (c *Client) Run(cmd string) (Result, error) {
	ctx, cancel := context.WithTimeout(context.Background(), DefaultRunTimeout)
	defer cancel()
	return c.RunContext(ctx, cmd)
}

// RunContext executes cmd honoring ctx cancellation/deadlines by closing the
// SSH session when ctx completes, and caps stdout/stderr at 1 MiB each.
func (c *Client) RunContext(ctx context.Context, cmd string) (Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if c == nil || c.ssh == nil {
		return Result{}, errors.New("ssh client is closed")
	}
	sess, err := c.ssh.NewSession()
	if err != nil {
		return Result{}, err
	}

	out := limitedBuffer{limit: maxOutputBytes}
	errb := limitedBuffer{limit: maxOutputBytes}
	sess.Stdout = &out
	sess.Stderr = &errb

	done := make(chan struct{})
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		select {
		case <-done:
		case <-ctx.Done():
			_ = sess.Close()
		}
	}()

	runErr := sess.Run(cmd)
	close(done)
	<-watchDone
	_ = sess.Close()

	res := Result{Stdout: out.buf.String(), Stderr: errb.buf.String()}
	if err := ctx.Err(); err != nil && runErr != nil {
		return res, err
	}
	if runErr == nil {
		return res, nil
	}
	var ee *xssh.ExitError
	if errors.As(runErr, &ee) {
		res.Exit = ee.ExitStatus()
		return res, nil
	}
	return res, runErr
}

// MustRun runs cmd and returns an error if the exit code is non-zero.
func (c *Client) MustRun(cmd string) (string, error) {
	r, err := c.Run(cmd)
	if err != nil {
		return "", err
	}
	if r.Exit != 0 {
		return r.Stdout, fmt.Errorf("command failed (exit %d): %s: %s", r.Exit, cmd, strings.TrimSpace(r.Stderr))
	}
	return r.Stdout, nil
}

// Out runs cmd and returns trimmed stdout (ignoring exit code).
func (c *Client) Out(cmd string) string {
	r, _ := c.Run(cmd)
	return strings.TrimSpace(r.Stdout)
}

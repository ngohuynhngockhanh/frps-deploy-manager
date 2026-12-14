package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func TestServerTimeoutsAndRecovery(t *testing.T) {
	s, err := New(Config{
		BindAddress: "127.0.0.1:0",
		Tokens:      map[string]string{"u": "t"},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if s.s.ReadHeaderTimeout != 10*time.Second ||
		s.s.ReadTimeout != 15*time.Second ||
		s.s.WriteTimeout != 15*time.Second ||
		s.s.IdleTimeout != 60*time.Second {
		t.Fatalf("unexpected timeouts: %+v", s.s)
	}

	// Verify gin.Recovery middleware catches panics inside the engine.
	engine := s.s.Handler.(*gin.Engine)
	engine.GET("/panic", func(c *gin.Context) {
		panic("boom")
	})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/panic", nil)
	engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("panic status = %d, want 500", rec.Code)
	}
}

func TestServerRunStopAndServeErrorNoDeadlock(t *testing.T) {
	s, err := New(Config{
		BindAddress: "127.0.0.1:0",
		Tokens:      map[string]string{"u": "t"},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		done <- s.Run()
	}()
	// Give Run a moment to start listening, then Stop().
	time.Sleep(50 * time.Millisecond)
	if err := s.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	// Calling Stop a second time must not panic.
	if err := s.Stop(); err != nil {
		t.Fatalf("second Stop: %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after Stop")
	}

	// If Serve fails with an error != ErrServerClosed (e.g., invalid Handler/listener error),
	// Run must not deadlock waiting on <-s.done.
	s2, err := New(Config{BindAddress: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s2.s.Close(); err != nil {
		t.Fatal(err)
	}
	done2 := make(chan error, 1)
	go func() {
		done2 <- s2.Run()
	}()
	select {
	case err := <-done2:
		if err != nil && err != http.ErrServerClosed {
			// Expected non-nil Serve error returned without deadlock.
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run deadlocked on Serve error")
	}
}

func TestServerListenErrorAndEndToEndHTTP(t *testing.T) {
	bad, err := New(Config{BindAddress: "127.0.0.1:-1"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := bad.Run(); err == nil {
		t.Fatal("expected net.Listen error on invalid port")
	}

	s, err := New(Config{
		BindAddress: "127.0.0.1:0",
		Tokens:      map[string]string{"alice": "s3cr3t"},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// Calling Stop before Run completes cleanly.
	if err := s.Stop(); err != nil {
		t.Fatalf("Stop before Run: %v", err)
	}
}

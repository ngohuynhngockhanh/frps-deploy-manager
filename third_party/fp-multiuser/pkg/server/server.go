package server

import (
	"context"
	"log"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gofrp/fp-multiuser/pkg/server/controller"

	"github.com/gin-gonic/gin"
)

type Config struct {
	BindAddress string
	Tokens      map[string]string
}

type Server struct {
	cfg Config

	s         *http.Server
	done      chan struct{}
	closeDone sync.Once
	stopping  uint32
}

func New(cfg Config) (*Server, error) {
	s := &Server{
		cfg:  cfg,
		done: make(chan struct{}),
	}
	if err := s.init(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Server) Run() error {
	l, err := net.Listen("tcp", s.cfg.BindAddress)
	if err != nil {
		return err
	}
	log.Printf("HTTP server listen on %s", l.Addr().String())
	errCh := make(chan error, 1)
	go func() {
		errCh <- s.s.Serve(l)
	}()

	select {
	case err := <-errCh:
		if err == http.ErrServerClosed && atomic.LoadUint32(&s.stopping) == 1 {
			<-s.done
			return nil
		}
		if err != nil && err != http.ErrServerClosed {
			log.Printf("error shutdown HTTP server: %v", err)
		}
		return err
	case <-s.done:
		return nil
	}
}

func (s *Server) Stop() error {
	atomic.StoreUint32(&s.stopping, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := s.s.Shutdown(ctx)
	s.closeDone.Do(func() { close(s.done) })
	if err != nil {
		return err
	}
	log.Printf("HTTP server exited")
	return nil
}

func (s *Server) init() error {
	if err := s.initHTTPServer(); err != nil {
		log.Printf("init HTTP server error: %v", err)
		return err
	}
	return nil
}

func (s *Server) initHTTPServer() error {
	gin.SetMode(gin.ReleaseMode)
	engine := gin.New()
	engine.Use(gin.Recovery())

	s.s = &http.Server{
		Handler:           engine,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	controller.NewOpController(s.cfg.Tokens).Register(engine)
	return nil
}

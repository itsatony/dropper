package dropper

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/yamux"
)

// The tunnel is one outbound HTTPS connection from the agent, upgraded and multiplexed. The
// relay sends ordinary HTTP requests to the agent over it, so a machine still needs no open
// port. What a request may do is decided by the agent alone (dropper.remote.agent.go).

func tunnelConfig(logger *slog.Logger) *yamux.Config {
	c := yamux.DefaultConfig()
	c.LogOutput = nil
	c.Logger = slog.NewLogLogger(logger.Handler(), slog.LevelDebug)
	return c
}

// tunnels holds the connected agents of the relay.
type tunnels struct {
	mu sync.Mutex
	m  map[string]*yamux.Session
}

func (t *tunnels) set(agent string, s *yamux.Session) {
	t.mu.Lock()
	old := t.m[agent]
	if t.m == nil {
		t.m = map[string]*yamux.Session{}
	}
	t.m[agent] = s
	t.mu.Unlock()
	if old != nil {
		_ = old.Close()
	}
}

func (t *tunnels) drop(agent string, s *yamux.Session) {
	t.mu.Lock()
	if t.m[agent] == s {
		delete(t.m, agent)
	}
	t.mu.Unlock()
}

func (t *tunnels) get(agent string) *yamux.Session {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.m[agent]
}

func (t *tunnels) closeAll() {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, s := range t.m {
		_ = s.Close()
	}
}

// ErrAgentOffline means the agent has no tunnel.
var ErrAgentOffline = errors.New(ErrMsgAgentOffline)

// newTunnelTransport returns an HTTP transport whose "host" is an agent name.
func (rl *Relay) newTunnelTransport() *http.Transport {
	return &http.Transport{
		DisableKeepAlives:  true, // streams are cheap, and none may outlive its session
		DisableCompression: true,
		DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			s := rl.tunnels.get(strings.TrimSuffix(host, TunnelHostSuffix))
			if s == nil {
				return nil, ErrAgentOffline
			}
			return s.Open()
		},
	}
}

// handleAgentTunnel upgrades an authenticated agent request to the tunnel.
func (rl *Relay) handleAgentTunnel(w http.ResponseWriter, r *http.Request) {
	agent := agentName(r)
	if r.Header.Get(HeaderUpgrade) != TunnelProtocol {
		RespondError(w, http.StatusUpgradeRequired, ErrCodeBadRequest, ErrMsgBadRequest)
		return
	}
	conn, buf, err := http.NewResponseController(w).Hijack()
	if err != nil {
		RespondError(w, http.StatusInternalServerError, ErrCodeInternal, ErrMsgInternal)
		return
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Time{}) // drop the deadlines of the HTTP request
	if _, err := fmt.Fprintf(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: %s\r\n\r\n", TunnelProtocol); err != nil {
		return
	}
	s, err := yamux.Client(&bufferedConn{Conn: conn, r: buf}, tunnelConfig(rl.logger))
	if err != nil {
		return
	}
	rl.tunnels.set(agent, s)
	rl.logger.Info(LogMsgTunnelUp, LogFieldAgent, agent)
	select {
	case <-s.CloseChan():
	case <-rl.stop:
	}
	_ = s.Close()
	rl.tunnels.drop(agent, s)
	rl.logger.Info(LogMsgTunnelDown, LogFieldAgent, agent)
}

// bufferedConn reads through the buffer the HTTP server may already have filled.
type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// --- agent side ---

// tunnelLoop keeps the tunnel up until ctx ends.
func (a *Agent) tunnelLoop(ctx context.Context) {
	client := &http.Client{Transport: &http.Transport{ // HTTP/1.1 only: HTTP/2 has no Upgrade
		Proxy: http.ProxyFromEnvironment, TLSHandshakeTimeout: TunnelHandshakeTimeout,
		ResponseHeaderTimeout: TunnelHandshakeTimeout, Protocols: http1Only(),
	}}
	h := newAgentAPI(a.cfg, a.logger)
	backoff := a.bmin
	for ctx.Err() == nil {
		began := time.Now()
		err := a.runTunnel(ctx, client, h)
		if ctx.Err() != nil {
			return
		}
		if time.Since(began) > TunnelStableAfter {
			backoff = a.bmin
		}
		wait := backoff
		if errors.Is(err, errTunnelUnsupported) {
			wait = TunnelRetryUnsupported // a relay older than 1.4.0
		} else if backoff *= 2; backoff > a.bmax {
			backoff = a.bmax
		}
		a.logger.Info(LogMsgTunnelDown, LogFieldError, err, LogFieldDuration, wait.Milliseconds())
		sleepCtx(ctx, wait)
	}
}

func http1Only() *http.Protocols {
	p := new(http.Protocols)
	p.SetHTTP1(true)
	return p
}

var errTunnelUnsupported = errors.New("the relay does not support tunnels")

func (a *Agent) runTunnel(ctx context.Context, client *http.Client, h http.Handler) error {
	req, err := a.newRequest(ctx, http.MethodGet, PathAgentTunnel, nil)
	if err != nil {
		return err
	}
	req.Header.Set(HeaderConnection, HeaderUpgrade)
	req.Header.Set(HeaderUpgrade, TunnelProtocol)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusSwitchingProtocols:
	case http.StatusNotFound, http.StatusMethodNotAllowed:
		return errTunnelUnsupported
	default:
		return fmt.Errorf("tunnel: relay answered %d", resp.StatusCode)
	}
	rwc, ok := resp.Body.(io.ReadWriteCloser)
	if !ok {
		return errTunnelUnsupported
	}
	s, err := yamux.Server(rwc, tunnelConfig(a.logger))
	if err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = s.Close() })
	defer stop()
	defer func() { _ = s.Close() }()
	a.logger.Info(LogMsgTunnelUp)
	srv := &http.Server{Handler: h, ReadHeaderTimeout: DefaultReadHeaderTimeout}
	err = srv.Serve(s)
	_ = srv.Close() // ends requests that still run
	return err
}

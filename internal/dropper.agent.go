package dropper

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"time"
)

// Agent is the pull side of dropper: it long-polls the relay and applies commands.
type Agent struct {
	cfg      *AgentConfig
	logger   *slog.Logger
	client   *http.Client
	writer   *Writer
	manifest *Manifest
	wait     time.Duration
	bmin     time.Duration
	bmax     time.Duration
}

// AgentOptions lets tests shorten timings.
type AgentOptions struct {
	Wait       time.Duration
	BackoffMin time.Duration
	BackoffMax time.Duration
	HTTPClient *http.Client
}

// NewAgent builds an agent from its configuration.
func NewAgent(cfg *AgentConfig, logger *slog.Logger, opts AgentOptions) (*Agent, error) {
	m, err := OpenManifest(cfg.ManifestPath, logger)
	if err != nil {
		return nil, err
	}
	a := &Agent{cfg: cfg, logger: logger, manifest: m, writer: NewWriter(cfg, m),
		wait: opts.Wait, bmin: opts.BackoffMin, bmax: opts.BackoffMax, client: opts.HTTPClient}
	if a.wait <= 0 {
		a.wait = DefaultWorkWait
	}
	if a.bmin <= 0 {
		a.bmin = AgentBackoffMin
	}
	if a.bmax <= 0 {
		a.bmax = AgentBackoffMax
	}
	if a.client == nil {
		a.client = &http.Client{} // per-request timeouts via context
	}
	return a, nil
}

// Close releases the manifest.
func (a *Agent) Close() error { return a.manifest.Close() }

func (a *Agent) newRequest(ctx context.Context, method, path string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, a.cfg.RelayURL+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set(HeaderAuthorization, BearerPrefix+a.cfg.Token())
	req.Header.Set(HeaderUserAgent, AgentUserAgent)
	if body != nil {
		req.Header.Set(HeaderContentType, ContentTypeJSON)
	}
	return req, nil
}

// Run polls until ctx is cancelled. Network errors back off exponentially.
func (a *Agent) Run(ctx context.Context) error {
	a.logger.Info(LogMsgAgentStarted, LogFieldAgent, a.cfg.AgentName)
	hbCtx, stopHB := context.WithCancel(ctx)
	defer stopHB()
	go a.heartbeatLoop(hbCtx)
	tunnelDone := make(chan struct{})
	go func() { defer close(tunnelDone); a.tunnelLoop(hbCtx) }()
	defer func() { stopHB(); <-tunnelDone }()
	backoff := a.bmin
	for ctx.Err() == nil {
		cmds, err := a.poll(ctx)
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			a.logger.Warn(LogMsgAgentWorkFailed, LogFieldError, err)
			a.logger.Info(LogMsgAgentBackoff, LogFieldDuration, backoff.Milliseconds())
			sleepCtx(ctx, backoff)
			if backoff *= 2; backoff > a.bmax {
				backoff = a.bmax
			}
			continue
		}
		backoff = a.bmin
		for _, c := range cmds {
			if ctx.Err() != nil {
				break
			}
			a.handle(ctx, c)
		}
	}
	return nil
}

func sleepCtx(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

func (a *Agent) poll(ctx context.Context) ([]WorkCommand, error) {
	pctx, cancel := context.WithTimeout(ctx, a.wait+AgentHTTPSlack)
	defer cancel()
	q := url.Values{QueryParamWait: {a.wait.String()}}
	req, err := a.newRequest(pctx, http.MethodGet, PathAgentWork+"?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("relay answered %d", resp.StatusCode)
	}
	var wr WorkResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, MaxWorkBodyBytes)).Decode(&wr); err != nil {
		return nil, err
	}
	return wr.Commands, nil
}

// handle applies one command and acks it. The ack is retried; if it cannot be delivered
// the relay serves the command again and the agent's operations are idempotent.
func (a *Agent) handle(ctx context.Context, c WorkCommand) {
	var res *AckResult
	switch c.Kind {
	case CmdKindDeliver:
		res = a.deliver(ctx, c)
		if res.Status == AckStatusOK {
			a.logger.Info(LogMsgAgentWritten, LogFieldBatch, c.BatchID, LogFieldCommand, c.ID)
		}
	case CmdKindDelete:
		res = a.writer.Delete(c)
		a.logger.Info(LogMsgAgentDeleted, LogFieldBatch, c.BatchID, LogFieldStatus, res.Status)
	case CmdKindFetch:
		res = a.fetch(ctx, c)
		a.logger.Info(LogMsgAgentServed, LogFieldCommand, c.ID, LogFieldPath, c.Path, LogFieldStatus, res.Status)
	default:
		res = &AckResult{Status: AckStatusRejected, Detail: ErrMsgAgentBadCommand}
	}
	if res.Status != AckStatusOK {
		a.logger.Warn(LogMsgAgentCommandErr, LogFieldCommand, c.ID, LogFieldStatus, res.Status, LogFieldError, res.Detail)
	}
	body, _ := json.Marshal(AckRequest{Status: res.Status, SHA256: res.SHA256, WrittenPath: res.WrittenPath, LocalPath: res.LocalPath, Detail: res.Detail})
	backoff := a.bmin
	for attempt := 0; attempt < AckAttempts && ctx.Err() == nil; attempt++ {
		if err := a.ack(ctx, c.ID, body); err == nil {
			return
		} else {
			a.logger.Warn(LogMsgAgentWorkFailed, LogFieldError, err)
		}
		sleepCtx(ctx, backoff)
		if backoff *= 2; backoff > a.bmax {
			backoff = a.bmax
		}
	}
}

func (a *Agent) deliver(ctx context.Context, c WorkCommand) *AckResult {
	req, err := a.newRequest(ctx, http.MethodGet, PathAgentBlob+url.PathEscape(c.ID), nil)
	if err != nil {
		return &AckResult{Status: AckStatusError, Detail: err.Error()}
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return &AckResult{Status: AckStatusError, Detail: fmt.Sprintf("%s: %v", ErrMsgAgentFetch, err)}
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return &AckResult{Status: AckStatusError, Detail: fmt.Sprintf("%s: relay answered %d", ErrMsgAgentFetch, resp.StatusCode)}
	}
	return a.writer.Deliver(c, resp.Body)
}

func (a *Agent) ack(ctx context.Context, id string, body []byte) error {
	req, err := a.newRequest(ctx, http.MethodPost, PathAgentAck+url.PathEscape(id), bytes.NewReader(body))
	if err != nil {
		return err
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, MaxAckBodyBytes))
	if resp.StatusCode == http.StatusNotFound {
		return nil // already acked or dropped: nothing more to do
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("ack answered %d", resp.StatusCode)
	}
	return nil
}

// heartbeatLoop keeps last-seen fresh while a long delivery is in progress.
func (a *Agent) heartbeatLoop(ctx context.Context) {
	t := time.NewTicker(AgentHeartbeatEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			req, err := a.newRequest(ctx, http.MethodPost, PathAgentHeartbeat, nil)
			if err != nil {
				continue
			}
			if resp, err := a.client.Do(req); err == nil {
				_ = resp.Body.Close()
			}
		}
	}
}

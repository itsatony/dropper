package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	dropperroot "github.com/vAudience/dropper"
	dropper "github.com/vAudience/dropper/internal"

	"github.com/itsatony/go-version"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, dropper.FatalFormat, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if err := version.Initialize(version.WithEmbedded(dropperroot.VersionsYAML)); err != nil {
		return fmt.Errorf("%s: %w", dropper.ErrMsgVersionInit, err)
	}
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, dropper.UsageFormat)
		return fmt.Errorf("missing mode")
	}
	mode, rest := args[0], args[1:]
	switch mode {
	case dropper.ModeRelay:
		return runRelay(rest)
	case dropper.ModeAgent:
		return runAgent(rest)
	case dropper.ModeOpen:
		return runOpen(rest)
	case dropper.ModeKeygen:
		return runKeygen(rest)
	case dropper.ModeLink:
		return dropper.RunLink(rest, dropper.DefaultOperatorEnv())
	case dropper.ModeVersion:
		fmt.Println(version.MustGet().Project.Version)
		return nil
	default:
		fmt.Fprint(os.Stderr, dropper.UsageFormat)
		return fmt.Errorf("unknown mode %q", mode)
	}
}

func signalContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
}

func runRelay(args []string) error {
	fs := flag.NewFlagSet(dropper.ModeRelay, flag.ContinueOnError)
	configPath := fs.String(dropper.FlagConfigName, "", dropper.FlagConfigUsage)
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := dropper.LoadConfig(*configPath)
	if err != nil {
		return err
	}
	info := version.MustGet()
	logger := dropper.NewLogger(cfg.Relay.Logging, info.Project.Version)
	logger.Info(dropper.LogMsgStarting, dropper.LogFieldPort, cfg.Relay.ListenPort)

	relay, err := dropper.NewRelay(cfg, logger, dropperroot.StaticFS, dropperroot.TemplateFS, dropper.RelayOptions{})
	if err != nil {
		return fmt.Errorf("%s: %w", dropper.ErrMsgServerStart, err)
	}
	errCh := make(chan error, 1)
	go func() { errCh <- relay.Start() }()
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP) // logrotate: reopen the audit log
	go func() {
		for range hup {
			if err := relay.ReopenAudit(); err != nil {
				logger.Error(dropper.ErrMsgAuditOpen, dropper.LogFieldError, err)
			}
		}
	}()

	ctx, stop := signalContext()
	defer stop()
	select {
	case <-ctx.Done():
		logger.Info(dropper.LogMsgShutdownSignal)
	case err := <-errCh:
		if err != nil {
			return fmt.Errorf("%s: %w", dropper.ErrMsgServerStart, err)
		}
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), dropper.DefaultShutdownTimeout)
	defer cancel()
	if err := relay.Shutdown(shutdownCtx); err != nil {
		logger.Error(dropper.ErrMsgShutdownError, dropper.LogFieldError, err)
	}
	logger.Info(dropper.LogMsgShutdownComplete)
	return nil
}

func runAgent(args []string) error {
	fs := flag.NewFlagSet(dropper.ModeAgent, flag.ContinueOnError)
	configPath := fs.String(dropper.FlagConfigName, "", dropper.FlagConfigUsage)
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := dropper.LoadAgentConfig(*configPath)
	if err != nil {
		return err
	}
	logger := dropper.NewLogger(cfg.Logging, version.MustGet().Project.Version)
	agent, err := dropper.NewAgent(cfg, logger, dropper.AgentOptions{})
	if err != nil {
		return err
	}
	defer func() { _ = agent.Close() }()
	ctx, stop := signalContext()
	defer stop()
	err = agent.Run(ctx)
	logger.Info(dropper.LogMsgShutdownComplete)
	return err
}

func runOpen(args []string) error {
	if len(args) != 1 {
		fmt.Fprint(os.Stderr, dropper.OpenUsage)
		return fmt.Errorf("expected exactly one file argument")
	}
	return dropper.Open(args[0], os.Stdin, os.Stdout)
}

func runKeygen(args []string) error {
	if len(args) != 1 {
		fmt.Fprint(os.Stderr, dropper.KeygenUsage)
		return fmt.Errorf("expected exactly one identity file argument")
	}
	recipient, err := dropper.EnsureIdentityFile(args[0])
	if err != nil {
		return err
	}
	fmt.Println(recipient)
	return nil
}

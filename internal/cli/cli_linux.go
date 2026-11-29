// Package cli implements the sshscope command line.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"sshscope/internal/auth"
	"sshscope/internal/control"
	"sshscope/internal/service"
)

const unit = "sshscope.service"

const usage = `Usage: sshscope [open|serve|status|restart|--version|--help]

  open       Open an authorized browser tab (default)
  serve      Run the service in the foreground
  status     Check service availability
  restart    Restart the installed user systemd unit
`

type runner struct {
	runtime   string
	status    func(context.Context, string) error
	launch    func(context.Context, string) (control.LaunchFile, error)
	state     func(context.Context, string, string) (string, error)
	discard   func(context.Context, string, string) error
	serve     func(context.Context, string, func()) error
	systemctl func(context.Context, ...string) ([]byte, error)
	browser   func(string) (<-chan error, error)
}

func Run(ctx context.Context, args []string, version string, output, diagnostics io.Writer) int {
	r := runner{
		runtime: os.Getenv("XDG_RUNTIME_DIR"),
		status:  control.Status, launch: control.Launch, serve: service.Run,
		state: control.LaunchState, discard: control.Discard,
		browser: openBrowser, systemctl: runSystemctl,
	}
	return r.run(ctx, args, version, output, diagnostics)
}

func (r runner) run(ctx context.Context, args []string, version string, output, diagnostics io.Writer) int {
	command := "open"
	if len(args) > 1 {
		fmt.Fprint(diagnostics, usage)
		return 2
	}
	if len(args) == 1 {
		command = args[0]
	}
	var err error
	switch command {
	case "--help", "-h":
		fmt.Fprint(output, usage)
	case "--version":
		fmt.Fprintln(output, version)
	case "open":
		err = r.open(ctx)
	case "serve":
		err = r.serve(ctx, r.runtime, func() { fmt.Fprintln(output, "SSHScope is ready.") })
	case "status":
		err = r.status(ctx, r.runtime)
		if err == nil {
			fmt.Fprintln(output, "SSHScope is running.")
		} else if errors.Is(err, control.ErrUnavailable) {
			err = errors.New("SSHScope is not running. Open it with sshscope open or start it with sshscope serve.")
		}
	case "restart":
		ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		if err = r.manage(ctx, "restart"); err == nil {
			err = r.waitReady(ctx)
		}
		if err == nil {
			fmt.Fprintln(output, "SSHScope restarted.")
		}
	default:
		fmt.Fprint(diagnostics, usage)
		return 2
	}
	if err != nil {
		fmt.Fprintln(diagnostics, err)
		return 1
	}
	return 0
}

func (r runner) open(ctx context.Context) error {
	startup, stopStartup := context.WithTimeout(ctx, 15*time.Second)
	defer stopStartup()
	file, err := r.launch(startup, r.runtime)
	if errors.Is(err, control.ErrUnavailable) {
		if err := r.manage(startup, "start"); err != nil {
			return err
		}
		if err := r.waitReady(startup); err != nil {
			return err
		}
		file, err = r.launch(startup, r.runtime)
	}
	if err != nil {
		return err
	}
	stopStartup()

	used := false
	defer func() {
		if !used {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
			defer cancel()
			_ = r.discard(cleanup, r.runtime, file.Name)
		}
	}()
	browserDone, err := r.browser(file.URI)
	if err != nil {
		return errBrowser
	}
	wait, cancel := context.WithTimeout(ctx, auth.LaunchTTL)
	defer cancel()
	ticker := time.NewTicker(150 * time.Millisecond)
	defer ticker.Stop()
	for {
		state, err := r.state(wait, r.runtime, file.Name)
		if err == nil && state == control.LaunchUsed {
			used = true
			return nil
		}
		if err == nil && state == control.LaunchFailed {
			return errBrowser
		}
		select {
		case err := <-browserDone:
			if err != nil {
				return errBrowser
			}
			// A successful launcher exit does not mean the browser has read the file.
			browserDone = nil
		case <-wait.Done():
			return errBrowser
		case <-ticker.C:
		}
	}
}

var errBrowser = errors.New("browser authorization did not complete; check that xdg-open is installed and your default browser can open private file URLs (including sandbox permissions), then run sshscope again")

func (r runner) manage(ctx context.Context, action string) error {
	state, err := r.systemctl(ctx, "show", "--property=LoadState", "--value", unit)
	if err != nil {
		return errors.New("cannot reach user systemd; run from a user login session with systemd, or run sshscope serve in one terminal and sshscope open in another")
	}
	if strings.TrimSpace(string(state)) != "loaded" {
		return errors.New("sshscope.service is not loadable; install the user unit, or run sshscope serve in one terminal and sshscope open in another")
	}
	if _, err := r.systemctl(ctx, action, unit); err != nil {
		return errors.New("could not change the user systemd service; check systemctl --user status sshscope.service or run sshscope serve")
	}
	return nil
}

func (r runner) waitReady(ctx context.Context) error {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		err := r.status(ctx, r.runtime)
		if err == nil {
			return nil
		}
		if !errors.Is(err, control.ErrUnavailable) {
			return err
		}
		select {
		case <-ctx.Done():
			return errors.New("service did not become ready; check systemctl --user status sshscope.service")
		case <-ticker.C:
		}
	}
}

func runSystemctl(ctx context.Context, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, "systemctl", append([]string{"--user"}, args...)...).Output()
}

func openBrowser(uri string) (<-chan error, error) {
	cmd := exec.Command("xdg-open", uri)
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	return done, nil
}

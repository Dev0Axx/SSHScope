package cli

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"sshscope/internal/control"
)

func TestCLICommands(t *testing.T) {
	for _, args := range [][]string{nil, {"open"}, {"serve"}, {"status"}, {"restart"}, {"--help"}, {"--version"}, {"unexpected"}} {
		var output, diagnostics bytes.Buffer
		var actions []string
		file := control.LaunchFile{Name: "filename", URI: "file:///test/browser-launch.html"}
		r := runner{
			launch: func(context.Context, string) (control.LaunchFile, error) {
				actions = append(actions, "launch")
				return file, nil
			},
			status: func(context.Context, string) error {
				actions = append(actions, "status")
				return nil
			},
			serve: func(_ context.Context, _ string, ready func()) error {
				actions = append(actions, "serve")
				ready()
				return nil
			},
			browser: func(url string) (<-chan error, error) {
				actions = append(actions, "browser")
				if url != file.URI {
					t.Error("unexpected browser URL")
				}
				return nil, nil
			},
			state: func(context.Context, string, string) (string, error) { return control.LaunchUsed, nil },
			systemctl: func(_ context.Context, args ...string) ([]byte, error) {
				actions = append(actions, args[0])
				return []byte("loaded\n"), nil
			},
		}
		command := "open"
		if len(args) > 0 {
			command = args[0]
		}
		want := map[string][]string{
			"open": {"launch", "browser"}, "serve": {"serve"}, "status": {"status"},
			"restart": {"show", "restart", "status"},
		}[command]
		rc := r.run(context.Background(), args, "test-version", &output, &diagnostics)
		if command == "unexpected" {
			if rc != 2 {
				t.Fatal("unknown command was accepted")
			}
		} else if rc != 0 {
			t.Fatalf("command %s failed", command)
		}
		if !reflect.DeepEqual(actions, want) {
			t.Fatalf("command %s ran wrong operations: %v", command, actions)
		}
		if command == "--help" && !strings.Contains(output.String(), "Usage:") ||
			command == "--version" && output.String() != "test-version\n" {
			t.Fatal("missing CLI output")
		}
		if strings.Contains(output.String(), file.URI) || strings.Contains(diagnostics.String(), file.URI) {
			t.Fatal("CLI exposed token")
		}
	}
}

func TestCLIAutostartAndSanitizedBrowserError(t *testing.T) {
	file := control.LaunchFile{Name: "filename", URI: "file:///test/browser-launch.html"}
	var actions []string
	launches := 0
	r := runner{
		launch: func(context.Context, string) (control.LaunchFile, error) {
			launches++
			if launches == 1 {
				return control.LaunchFile{}, control.ErrUnavailable
			}
			return file, nil
		},
		status: func(context.Context, string) error { return nil },
		systemctl: func(_ context.Context, args ...string) ([]byte, error) {
			actions = append(actions, args[0])
			return []byte("loaded"), nil
		},
		browser: func(url string) (<-chan error, error) { return nil, errors.New(url) },
		discard: func(_ context.Context, _ string, name string) error {
			actions = append(actions, "discard "+name)
			return nil
		},
	}
	var output, diagnostics bytes.Buffer
	if rc := r.run(context.Background(), nil, "dev", &output, &diagnostics); rc != 1 ||
		!reflect.DeepEqual(actions, []string{"show", "start", "discard " + file.Name}) || strings.Contains(diagnostics.String(), file.URI) {
		t.Fatal("autostart or launcher error sanitization failed")
	}
	r.launch = func(context.Context, string) (control.LaunchFile, error) {
		return control.LaunchFile{}, control.ErrUnavailable
	}
	r.systemctl = func(context.Context, ...string) ([]byte, error) { return []byte("not-found"), nil }
	diagnostics.Reset()
	if rc := r.run(context.Background(), nil, "dev", &output, &diagnostics); rc != 1 ||
		!strings.Contains(diagnostics.String(), "sshscope serve") {
		t.Fatal("no instructions for unavailable unit")
	}
}

func TestCLIWaitsForSocketAfterSystemdStart(t *testing.T) {
	file := control.LaunchFile{Name: "launch"}
	var actions []string
	attempts := 0
	r := runner{
		systemctl: func(_ context.Context, args ...string) ([]byte, error) {
			actions = append(actions, args[0])
			if args[len(args)-1] != unit {
				t.Fatalf("unexpected unit: %v", args)
			}
			return []byte("loaded"), nil
		},
		status: func(context.Context, string) error {
			actions = append(actions, "status")
			if attempts++; attempts == 1 {
				return control.ErrUnavailable
			}
			return nil
		},
		launch: func(context.Context, string) (control.LaunchFile, error) {
			actions = append(actions, "launch")
			if attempts == 0 {
				return control.LaunchFile{}, control.ErrUnavailable
			}
			return file, nil
		},
		browser: func(string) (<-chan error, error) {
			actions = append(actions, "browser")
			return nil, nil
		},
		state: func(context.Context, string, string) (string, error) { return control.LaunchUsed, nil },
	}
	if err := r.open(t.Context()); err != nil {
		t.Fatal(err)
	}
	if want := []string{"launch", "show", "start", "status", "status", "launch", "browser"}; !reflect.DeepEqual(actions, want) {
		t.Fatalf("got %v, want %v", actions, want)
	}
}

func TestCLISuppressesSystemdDiagnostics(t *testing.T) {
	const secret = "synthetic-systemd-diagnostic"
	r := runner{
		launch: func(context.Context, string) (control.LaunchFile, error) {
			return control.LaunchFile{}, control.ErrUnavailable
		},
		systemctl: func(context.Context, ...string) ([]byte, error) { return nil, errors.New(secret) },
	}
	var output, diagnostics bytes.Buffer
	if rc := r.run(t.Context(), []string{"open"}, "dev", &output, &diagnostics); rc != 1 ||
		!strings.Contains(diagnostics.String(), "cannot reach user systemd") ||
		strings.Contains(diagnostics.String(), secret) {
		t.Fatal("unexpected systemd failure handling")
	}
}

func TestLauncherSuccessStillWaitsForExchange(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	file := control.LaunchFile{Name: "launch-file", URI: "file:///test/launch-file.html"}
	started := make(chan error, 1)
	started <- nil
	checked := make(chan struct{}, 1)
	discarded := make(chan string, 1)
	r := runner{
		launch:  func(context.Context, string) (control.LaunchFile, error) { return file, nil },
		browser: func(string) (<-chan error, error) { return started, nil },
		state: func(context.Context, string, string) (string, error) {
			select {
			case checked <- struct{}{}:
			default:
			}
			return "pending", nil
		},
		discard: func(ctx context.Context, _ string, name string) error {
			if ctx.Err() != nil {
				t.Error("cleanup inherited the canceled request context")
			}
			discarded <- name
			return nil
		},
	}
	done := make(chan error, 1)
	go func() { done <- r.open(ctx) }()
	<-checked
	select {
	case <-done:
		t.Fatal("a successful launcher exit was treated as a successful exchange")
	default:
	}
	cancel()
	if err := <-done; !errors.Is(err, errBrowser) {
		t.Fatal("did not surface the failed browser launch")
	}
	if name := <-discarded; name != file.Name {
		t.Fatal("did not discard the pending launch")
	}
}

// Package service runs the HTTP and control interfaces in one Linux process.
package service

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"sshscope/internal/api"
	"sshscope/internal/auth"
	"sshscope/internal/control"
	"sshscope/internal/discovery"
	"sshscope/internal/settings"
	"sshscope/internal/sources"
)

const maxHTTPConnections = 64

func Run(ctx context.Context, runtime string, ready func()) error {
	if os.Geteuid() == 0 {
		return errors.New("run SSHScope as a regular user")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	store, err := settings.NewStore("", "")
	if err != nil {
		return fmt.Errorf("initialize settings: %w", err)
	}
	registry, err := settings.OpenRegistry(store)
	if err != nil {
		return fmt.Errorf("load source registry: %w", err)
	}
	ipv6, err := reserveIPv6()
	if err != nil {
		return err
	}
	if ipv6 >= 0 {
		defer unix.Close(ipv6)
	}

	tcp, err := net.Listen("tcp4", api.Address)
	if err != nil {
		return fmt.Errorf("bind local HTTP interface: %w", err)
	}
	defer tcp.Close()

	origin := auth.NewOrigin()
	tokens := auth.New()
	defer tokens.Close()
	socket, err := control.Listen(runtime, origin, tokens)
	if err != nil {
		return fmt.Errorf("initialize control interface: %w", err)
	}

	server := api.NewServer(tokens, api.Dependencies{
		Registry: registry,
		Scan: func(ctx context.Context, active []sources.Source) (discovery.Result, error) {
			return discovery.Scan(ctx, active, discovery.Limits{})
		},
	}, origin)
	httpDone := make(chan error, 1)
	unixDone := make(chan error, 1)
	go func() {
		httpDone <- server.Serve(&limitedListener{Listener: tcp, slots: make(chan struct{}, maxHTTPConnections)})
	}()
	go func() { unixDone <- socket.Serve() }()
	if ready != nil {
		ready()
	}

	var httpErr, controlErr error
	httpExited, controlExited := false, false
	select {
	case <-ctx.Done():
	case httpErr = <-httpDone:
		httpExited = true
	case controlErr = <-unixDone:
		controlExited = true
	}

	tokens.Close()
	socket.StopAccepting()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	shutdownErr := server.Shutdown(shutdownCtx)
	if shutdownErr != nil {
		_ = server.Close()
	}
	if !httpExited {
		httpErr = <-httpDone
	}
	if !controlExited {
		controlErr = <-unixDone
	}
	if errors.Is(httpErr, http.ErrServerClosed) {
		httpErr = nil
	}
	return errors.Join(httpErr, controlErr, shutdownErr, socket.Close())
}

// Keep the canonical host from reaching an independent service on ::1 while
// this service uses IPv4. A bound but unlistened TCP socket refuses connections
// and permits browsers to fall back to the IPv4 loopback listener.
func reserveIPv6() (int, error) {
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if errors.Is(err, unix.EAFNOSUPPORT) || errors.Is(err, unix.EPROTONOSUPPORT) {
		return -1, nil
	}
	if err != nil {
		return -1, fmt.Errorf("reserve IPv6 loopback port: %w", err)
	}
	err = unix.Bind(fd, &unix.SockaddrInet6{Port: 8484, Addr: [16]byte{15: 1}})
	if err == nil {
		return fd, nil
	}
	unix.Close(fd)
	if errors.Is(err, unix.EADDRNOTAVAIL) {
		return -1, nil
	}
	return -1, fmt.Errorf("reserve IPv6 loopback port: %w", err)
}

type limitedListener struct {
	net.Listener
	slots chan struct{}
}

func (l *limitedListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.slots <- struct{}{}:
			return &limitedConnection{Conn: conn, release: func() { <-l.slots }}, nil
		default:
			_ = conn.Close()
		}
	}
}

type limitedConnection struct {
	net.Conn
	closeOnce sync.Once
	release   func()
}

func (c *limitedConnection) Close() error {
	err := c.Conn.Close()
	c.closeOnce.Do(c.release)
	return err
}

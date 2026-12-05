// Package service runs the HTTP and control interfaces in one Linux process.
package service

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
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

// Run serves the production loopback endpoint. The HTTP listener and the IPv6
// reservation always use the canonical port, so the installed service is
// unaffected by test isolation.
func Run(ctx context.Context, runtime string, ready func()) error {
	return run(ctx, runtime, ready, nil, api.Address)
}

// run is the testable core of Run. A non-nil listener is served as-is, which
// lets integration tests hold a socket bound to port 0 and avoid any race
// between choosing a free port and occupying it. With a nil listener the IPv4
// address is bound directly; its explicit port also fixes the IPv6 reservation.
// The IPv6 variant of the actual IPv4 port is reserved before serving so no
// other process can claim the origin's IPv6 address while the service runs.
func run(ctx context.Context, runtime string, ready func(), listener net.Listener, listenAddr string) error {
	if os.Geteuid() == 0 {
		return errors.New("run SSHScope as a regular user")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// run owns the listener: a caller-supplied one is closed on every exit path,
	// and a freshly bound one is closed below, so no path leaks the socket.
	if listener != nil {
		defer listener.Close()
	}
	store, err := settings.NewStore("", "")
	if err != nil {
		return fmt.Errorf("initialize settings: %w", err)
	}
	registry, err := settings.OpenRegistry(store)
	if err != nil {
		return fmt.Errorf("load source registry: %w", err)
	}

	port, err := loopbackPort(listener, listenAddr)
	if err != nil {
		return err
	}
	ipv6, err := reserveIPv6(port)
	if err != nil {
		return err
	}
	if ipv6 >= 0 {
		defer unix.Close(ipv6)
	}

	if listener == nil {
		listener, err = net.Listen("tcp4", listenAddr)
		if err != nil {
			return fmt.Errorf("bind local HTTP interface: %w", err)
		}
		defer listener.Close()
	}
	tcp := listener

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

// loopbackPort reports the TCP port whose IPv6 loopback variant run reserves.
// A pre-bound listener already fixes the port; otherwise the listen address must
// name an explicit port, which keeps the production endpoint and the occupied
// -endpoint tests deterministic without binding port 0.
func loopbackPort(listener net.Listener, listenAddr string) (int, error) {
	if listener != nil {
		addr, ok := listener.Addr().(*net.TCPAddr)
		if !ok {
			return 0, errors.New("HTTP listener is not a TCP address")
		}
		return addr.Port, nil
	}
	_, portText, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return 0, fmt.Errorf("parse local HTTP address: %w", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port <= 0 || port > 65535 {
		return 0, fmt.Errorf("local HTTP address has no valid port: %q", listenAddr)
	}
	return port, nil
}

// Keep the canonical host from reaching an independent service on ::1 while
// this service uses IPv4. A bound but unlistened TCP socket refuses connections
// and permits browsers to fall back to the IPv4 loopback listener.
func reserveIPv6(port int) (int, error) {
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if errors.Is(err, unix.EAFNOSUPPORT) || errors.Is(err, unix.EPROTONOSUPPORT) {
		return -1, nil
	}
	if err != nil {
		return -1, fmt.Errorf("reserve IPv6 loopback port: %w", err)
	}
	err = unix.Bind(fd, &unix.SockaddrInet6{Port: port, Addr: [16]byte{15: 1}})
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

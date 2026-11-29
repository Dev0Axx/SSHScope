package control

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"sshscope/internal/auth"
)

const (
	maxMessage = 1024
	maxClients = 16
)

type request struct {
	Operation string `json:"op"`
	File      string `json:"file,omitempty"`
}

type response struct {
	OK     bool   `json:"ok,omitempty"`
	Origin string `json:"origin,omitempty"`
	File   string `json:"file,omitempty"`
	State  string `json:"state,omitempty"`
	Error  string `json:"error,omitempty"`
}

type Server struct {
	listener   *net.UnixListener
	dir, lock  int
	socket     unix.Stat_t
	origin     string
	tokens     *auth.Tokens
	handoffMu  sync.Mutex
	handoffs   map[string]*handoff
	cleanupErr error
}

func Listen(runtime, origin string, tokens *auth.Tokens) (*Server, error) {
	if !auth.ValidOrigin(origin) || tokens == nil {
		return nil, errors.New("invalid control server configuration")
	}
	dir, err := openDirectory(runtime, true)
	if err != nil {
		return nil, err
	}
	keep := false
	defer func() {
		if !keep {
			unix.Close(dir)
		}
	}()
	lock, err := lockInstance(dir)
	if err != nil {
		return nil, err
	}
	defer func() {
		if !keep {
			unix.Close(lock)
		}
	}()
	if err := removeStale(dir); err != nil {
		return nil, err
	}
	if err := reapLaunchFiles(dir); err != nil {
		return nil, fmt.Errorf("remove stale browser launches: %w", err)
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath(dir), Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("bind control socket: %w", err)
	}
	listener.SetUnlinkOnClose(false)
	stat, err := inspectSocket(dir)
	if err != nil {
		listener.Close()
		return nil, fmt.Errorf("inspect newly bound control socket: %w", err)
	}
	// The socket is already inside a private 0700 directory.
	if err := unix.Fchmodat(dir, socketName, 0o600, 0); err != nil {
		listener.Close()
		return nil, errors.Join(fmt.Errorf("set control socket permissions: %w", err), removeSocket(dir, stat))
	}
	keep = true
	return &Server{listener: listener, dir: dir, lock: lock, socket: stat, origin: origin, tokens: tokens, handoffs: make(map[string]*handoff)}, nil
}

// Serve accepts at most maxClients workers. Each exchange has a fixed deadline.
func (s *Server) Serve() error {
	slots := make(chan struct{}, maxClients)
	var workers sync.WaitGroup
	defer workers.Wait()
	for {
		conn, err := s.listener.AcceptUnix()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		select {
		case slots <- struct{}{}:
			workers.Go(func() {
				defer func() { <-slots }()
				defer conn.Close()
				s.handle(conn)
			})
		default:
			conn.Close()
		}
	}
}

func (s *Server) StopAccepting() { _ = s.listener.Close() }

// Close is called after Serve has finished, so no worker can use its resources.
func (s *Server) Close() error {
	s.StopAccepting()
	s.tokens.Close()
	err := removeSocket(s.dir, s.socket)
	return errors.Join(s.cleanupErr, err, unix.Close(s.dir), unix.Close(s.lock))
}

func (s *Server) handle(conn *net.UnixConn) {
	if verifyPeer(conn, uint32(os.Geteuid())) != nil {
		return
	}
	if conn.SetDeadline(time.Now().Add(deadline)) != nil {
		return
	}
	var req request
	if readMessage(conn, &req) != nil {
		return
	}
	encoder := json.NewEncoder(conn)
	switch req.Operation {
	case "status":
		_ = encoder.Encode(response{OK: true, Origin: s.origin})
	case "launch":
		name, err := s.newHandoff()
		if err != nil {
			_ = encoder.Encode(response{Error: "could not prepare browser launch"})
		} else if encoder.Encode(response{OK: true, Origin: s.origin, File: name}) != nil {
			s.discardHandoff(name)
		}
	case "launch-state":
		if validLaunchName(req.File) {
			_ = encoder.Encode(response{OK: true, State: s.handoffState(req.File)})
		}
	case "discard-launch":
		if validLaunchName(req.File) {
			s.discardHandoff(req.File)
			_ = encoder.Encode(response{OK: true})
		}
	default:
		_ = encoder.Encode(response{Error: "unknown operation"})
	}
}

func Status(ctx context.Context, runtime string) error {
	_, err := call(ctx, runtime, request{Operation: "status"})
	return err
}

func call(ctx context.Context, runtime string, req request) (response, error) {
	conn, err := dial(ctx, runtime)
	if err != nil {
		return response{}, err
	}
	defer conn.Close()
	end := time.Now().Add(deadline)
	if ctxEnd, ok := ctx.Deadline(); ok && ctxEnd.Before(end) {
		end = ctxEnd
	}
	if err := conn.SetDeadline(end); err != nil {
		return response{}, errors.New("could not set control socket deadline")
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return response{}, errors.New("could not send control request")
	}
	var reply response
	if err := readMessage(conn, &reply); err != nil {
		return response{}, errors.New("invalid or unavailable control reply")
	}
	if !reply.OK {
		return response{}, errors.New("control request rejected; retry shortly")
	}
	return reply, nil
}

func readMessage(conn *net.UnixConn, into any) error {
	data, err := bufio.NewReaderSize(conn, maxMessage).ReadSlice('\n')
	if err != nil || len(data) > maxMessage {
		return errors.New("invalid control message")
	}
	return json.Unmarshal(data, into)
}

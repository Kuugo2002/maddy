package pop3

import (
	"crypto/tls"
	"errors"
	"net"
	"runtime/debug"
	"sync"

	"github.com/foxcpp/maddy/framework/config"
	modconfig "github.com/foxcpp/maddy/framework/config/module"
	tlsconfig "github.com/foxcpp/maddy/framework/config/tls"
	"github.com/foxcpp/maddy/framework/container"
	"github.com/foxcpp/maddy/framework/exterrors"
	"github.com/foxcpp/maddy/framework/log"
	"github.com/foxcpp/maddy/framework/module"
	"github.com/foxcpp/maddy/framework/module/modules"
	"github.com/foxcpp/maddy/framework/resource/netresource"
	"github.com/foxcpp/maddy/internal/auth"
	"github.com/foxcpp/maddy/internal/authz"
	"github.com/foxcpp/maddy/internal/updatepipe"
)

type Endpoint struct {
	addrs        []string
	endpoints    []config.Endpoint
	store        module.Storage
	auth         auth.SASLAuth
	storageNorm  authz.NormalizeFunc
	storageMap   module.Table
	tlsConfig    *tls.Config
	insecureAuth bool
	log          *log.Logger

	listeners []net.Listener
	acceptWG  sync.WaitGroup
	sessionWG sync.WaitGroup
	mu        sync.Mutex
	conns     map[net.Conn]struct{}
}

// Share the lock across POP3 listeners that use the same storage module.
var activeMaildrops sync.Map

type maildropKey struct {
	store module.Storage
	user  string
}

func New(c *container.C, name string, addrs []string) (container.LifetimeModule, error) {
	logger := c.DefaultLogger.Sublogger(name)
	return &Endpoint{
		addrs: addrs,
		log:   logger,
		auth:  auth.SASLAuth{Log: logger.Sublogger("auth")},
		conns: make(map[net.Conn]struct{}),
	}, nil
}

func (e *Endpoint) Name() string         { return "pop3" }
func (e *Endpoint) InstanceName() string { return "pop3" }

func (e *Endpoint) Configure(_ []string, cfg *config.Map) error {
	cfg.Callback("auth", e.auth.AddProvider)
	cfg.Custom("storage", false, true, nil, modconfig.StorageDirective, &e.store)
	cfg.Custom("tls", true, true, nil, tlsconfig.TLSDirective, &e.tlsConfig)
	cfg.Bool("insecure_auth", false, false, &e.insecureAuth)
	cfg.Bool("debug", true, false, &e.log.Debug)
	config.EnumMapped(cfg, "auth_map_normalize", true, false, authz.NormalizeFuncs, authz.NormalizeAuto, &e.auth.AuthNormalize)
	modconfig.Table(cfg, "auth_map", true, false, nil, &e.auth.AuthMap)
	config.EnumMapped(cfg, "storage_map_normalize", false, false, authz.NormalizeFuncs, authz.NormalizeAuto, &e.storageNorm)
	modconfig.Table(cfg, "storage_map", false, false, nil, &e.storageMap)
	if _, err := cfg.Process(); err != nil {
		return err
	}
	if len(e.auth.Plain) == 0 {
		return errors.New("pop3: auth is required")
	}

	e.auth.Log.Debug = e.log.Debug
	for _, s := range e.addrs {
		addr, err := config.ParseEndpoint(s)
		if err != nil {
			return exterrors.WithFields(err, map[string]any{"module": e.Name(), "address": s})
		}
		if addr.IsTLS() && e.tlsConfig == nil {
			return errors.New("pop3: implicit TLS listener requires a TLS configuration")
		}
		e.endpoints = append(e.endpoints, addr)
	}
	if e.tlsConfig == nil && !e.insecureAuth {
		return errors.New("pop3: configure TLS or explicitly enable insecure_auth")
	}
	if e.insecureAuth {
		e.log.Println("authentication over unencrypted connections is enabled")
	}
	return nil
}

func (e *Endpoint) Start() error {
	if store, ok := e.store.(updatepipe.Backend); ok {
		if err := store.EnableUpdatePipe(updatepipe.ModeReplicate); err != nil {
			e.log.Error("failed to initialize updates pipe", err)
		}
	}

	for _, addr := range e.endpoints {
		listener, err := netresource.Listen(addr.Network(), addr.Address())
		if err != nil {
			e.closeListeners()
			return exterrors.WithFields(err, map[string]any{"module": e.Name(), "address": addr.String()})
		}
		e.listeners = append(e.listeners, listener)
	}
	for i, listener := range e.listeners {
		addr := e.endpoints[i]
		e.log.Printf("listening on %v", addr)
		e.acceptWG.Go(func() {
			defer e.recoverPanic()
			e.accept(listener, addr.IsTLS())
		})
	}
	return nil
}

func (e *Endpoint) accept(listener net.Listener, implicitTLS bool) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				e.log.Error("failed to accept connection", err)
			}
			return
		}

		e.mu.Lock()
		e.conns[conn] = struct{}{}
		e.mu.Unlock()
		e.sessionWG.Go(func() {
			defer e.recoverPanic()
			defer func() {
				_ = conn.Close()
				e.mu.Lock()
				delete(e.conns, conn)
				e.mu.Unlock()
			}()
			e.serve(conn, implicitTLS)
		})
	}
}

func (e *Endpoint) recoverPanic() {
	if recover() != nil {
		e.log.Msg("panic in POP3 worker", "stack", string(debug.Stack()))
	}
}

func (e *Endpoint) closeListeners() {
	for _, listener := range e.listeners {
		if err := listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			e.log.Error("failed to close listener", err)
		}
	}
	e.listeners = nil
}

func (e *Endpoint) Stop() error {
	e.closeListeners()
	e.acceptWG.Wait()

	e.mu.Lock()
	for conn := range e.conns {
		_ = conn.Close()
	}
	e.mu.Unlock()
	e.sessionWG.Wait()
	return nil
}

func init() {
	modules.RegisterEndpoint("pop3", New)
}

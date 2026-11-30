package messaging

import (
	"context"
	"errors"

	"github.com/eika123/ifrit/core/discovery"
	"github.com/eika123/ifrit/reconcile"
	"github.com/eika123/ifrit/services"
)

type endpointConfig struct {
	msgHandler    MsgHandler
	streamHandler StreamHandler
	serviceOpts   []services.ServiceOption
	transportOpts []Option
}

// EndpointOption configures a scoped messaging Endpoint created via Open or Attach.
type EndpointOption func(*endpointConfig)

// WithMsgHandler binds an inbound unary message handler for this endpoint.
func WithMsgHandler(fn MsgHandler) EndpointOption {
	return func(c *endpointConfig) {
		c.msgHandler = fn
	}
}

// WithStreamHandler binds an inbound bidirectional stream handler for this endpoint.
func WithStreamHandler(fn StreamHandler) EndpointOption {
	return func(c *endpointConfig) {
		c.streamHandler = fn
	}
}

// WithServiceOptions forwards Fireflies service options (e.g. services.WithServiceVersion,
// services.WithHealthCheck, services.WithDataPlane, services.WithGRPCServers,
// services.WithConnsPerServer, services.WithSharedDataPlane) to services.Open when
// creating an Endpoint via Open.
func WithServiceOptions(opts ...services.ServiceOption) EndpointOption {
	return func(c *endpointConfig) {
		c.serviceOpts = append(c.serviceOpts, opts...)
	}
}

// WithTransportOptions forwards messaging transport options (e.g. WithMaxConcurrent,
// WithTimeout, WithAuthenticator) if Messaging has not yet been mounted on host.
func WithTransportOptions(opts ...Option) EndpointOption {
	return func(c *endpointConfig) {
		c.transportOpts = append(c.transportOpts, opts...)
	}
}

// Endpoint combines a Fireflies services.Endpoint (discovery, super-overlay,
// service accusations, optional DataPlane lifecycle) with scoped messaging over
// host's shared or dedicated Messaging transport, eliminating repeated serviceID
// arguments and coordinating Close().
type Endpoint struct {
	*services.Endpoint
	svc          *Service
	connProvider reconcile.ConnProvider
}

// Open announces serviceID in Fireflies ServiceDirectory (creating and auto-starting
// any private DataPlane configured via services.WithDataPlane / services.WithGRPCServers /
// services.WithConnsPerServer, or mounting onto services.WithSharedDataPlane), mounts
// Messaging on the endpoint's TransportHost, binds any configured handlers, and returns
// a scoped *Endpoint.
func Open(host services.Host, serviceID string, opts ...EndpointOption) (*Endpoint, error) {
	if host == nil {
		return nil, errors.New("messaging: host cannot be nil")
	}
	if err := discovery.ValidateServiceID(serviceID); err != nil {
		return nil, err
	}

	var cfg endpointConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	return services.Open(host, serviceID, func(_ services.Host, baseEp *services.Endpoint) (*Endpoint, error) {
		return attachEndpoint(baseEp.TransportHost(), baseEp, cfg)
	}, cfg.serviceOpts...)
}

// Attach mounts Messaging on host (or on ep's DataPlane when ep carries dedicated
// servers) and layers scoped messaging onto an existing *services.Endpoint (e.g. one
// that already carries a replicated store).
func Attach(host services.TransportHost, ep *services.Endpoint, opts ...EndpointOption) (*Endpoint, error) {
	if host == nil {
		return nil, errors.New("messaging: host cannot be nil")
	}
	if ep == nil {
		return nil, errors.New("messaging: service endpoint cannot be nil")
	}

	var cfg endpointConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	target := host
	if dp := ep.DataPlane(); dp != nil && len(dp.Addrs()) > 0 {
		target = dp
	}
	return attachEndpoint(target, ep, cfg)
}

func attachEndpoint(
	registerTarget services.TransportHost,
	baseEp *services.Endpoint,
	cfg endpointConfig,
) (*Endpoint, error) {
	svc, err := Register(registerTarget, cfg.transportOpts...)
	if err != nil {
		return nil, err
	}

	ep := &Endpoint{
		Endpoint: baseEp,
		svc:      svc,
	}
	if baseEp.DataPlane() != nil {
		ep.connProvider = baseEp.ConnProvider()
	}

	if cfg.msgHandler != nil {
		if err := ep.Handle(cfg.msgHandler); err != nil {
			return nil, err
		}
	}
	if cfg.streamHandler != nil {
		if err := ep.HandleStream(cfg.streamHandler); err != nil {
			return nil, err
		}
	}
	return ep, nil
}

// Handle registers (or clears, if handler == nil) the unary message handler for this endpoint.
func (e *Endpoint) Handle(handler MsgHandler) error {
	return e.svc.Handle(e.ID(), handler)
}

// HandleStream registers (or clears, if handler == nil) the bidirectional stream handler for this endpoint.
func (e *Endpoint) HandleStream(handler StreamHandler) error {
	return e.svc.HandleStream(e.ID(), handler)
}

// Send dispatches a synchronous unary message to addr routed to this endpoint's service ID.
func (e *Endpoint) Send(ctx context.Context, addr string, data []byte) ([]byte, error) {
	return e.svc.sendWithConnProvider(ctx, e.connProvider, e.ID(), addr, data)
}

// SendAsync dispatches a unary message to addr asynchronously and delivers the result on the returned channel.
func (e *Endpoint) SendAsync(addr string, data []byte) chan *Message {
	return e.svc.sendAsyncWithConnProvider(e.connProvider, e.ID(), addr, data)
}

// OpenStream opens a bidirectional byte stream to addr routed to this endpoint's service ID.
func (e *Endpoint) OpenStream(ctx context.Context, addr string) (chan<- []byte, <-chan []byte) {
	return e.svc.openStreamWithConnProvider(ctx, e.connProvider, e.ID(), addr)
}

// Close clears this endpoint's unary and stream handlers on the messaging service,
// stops any privately owned DataPlane, and unregisters the service from Fireflies ServiceDirectory.
func (e *Endpoint) Close() error {
	_ = e.svc.Handle(e.ID(), nil)
	_ = e.svc.HandleStream(e.ID(), nil)
	return e.Endpoint.Close()
}

package saprfc

import (
	"fmt"
	"net"

	"github.com/alice/mcp-rfc-go/pkg/sapni"
)

// Client is an RFC client for communicating with SAP Gateway
type Client struct {
	conn    *sapni.Conn
	host    string
	port    int
	version byte
}

// ClientConfig holds client configuration options
type ClientConfig struct {
	Host    string
	Port    int
	Version byte
}

// NewClient creates a new RFC client
func NewClient(cfg ClientConfig) *Client {
	if cfg.Version == 0 {
		cfg.Version = VersionV3
	}
	if cfg.Port == 0 {
		cfg.Port = 3300 // Default gateway port for instance 00
	}
	return &Client{
		host:    cfg.Host,
		port:    cfg.Port,
		version: cfg.Version,
	}
}

// Connect establishes connection to the SAP Gateway
func (c *Client) Connect() error {
	conn, err := sapni.Dial(c.host, c.port)
	if err != nil {
		return fmt.Errorf("failed to connect: %w", err)
	}
	c.conn = conn
	return nil
}

// Close closes the connection
func (c *Client) Close() error {
	if c.conn != nil {
		return c.conn.Close()
	}
	return nil
}

// CheckGateway sends a CHECK_GATEWAY request to verify connectivity
func (c *Client) CheckGateway() error {
	if c.conn == nil {
		return fmt.Errorf("not connected")
	}

	pkt := NewCheckGatewayPacket(c.version)
	_, err := c.conn.SendRecv(pkt.Bytes())
	if err != nil {
		return fmt.Errorf("check gateway failed: %w", err)
	}
	return nil
}

// RegisterClient registers as a normal client with the gateway
func (c *Client) RegisterClient(opts ...ClientOption) (*Packet, error) {
	if c.conn == nil {
		return nil, fmt.Errorf("not connected")
	}

	// Get local IP for registration
	localAddr := c.conn.LocalAddr().(*net.TCPAddr)

	// Build packet with options
	allOpts := append([]ClientOption{WithAddress(localAddr.IP)}, opts...)
	pkt := NewNormalClientPacket(allOpts...)

	resp, err := c.conn.SendRecv(pkt.Bytes())
	if err != nil {
		return nil, fmt.Errorf("register client failed: %w", err)
	}

	return ParsePacket(resp)
}

// SendMonitorCommand sends a gateway monitor command
func (c *Client) SendMonitorCommand(cmd byte) ([]byte, error) {
	if c.conn == nil {
		return nil, fmt.Errorf("not connected")
	}

	pkt := NewMonitorCmdPacket(c.version, cmd)
	return c.conn.SendRecv(pkt.Bytes())
}

// Noop sends a NOOP command to the gateway
func (c *Client) Noop() error {
	_, err := c.SendMonitorCommand(MonCmdNoop)
	return err
}

// GetGatewayInfo retrieves gateway information
func (c *Client) GetGatewayInfo() ([]byte, error) {
	return c.SendMonitorCommand(MonCmdGwInfo)
}

// GetClientInfo retrieves client information
func (c *Client) GetClientInfo() ([]byte, error) {
	return c.SendMonitorCommand(MonCmdCliInfo)
}

// GetConnectionTable retrieves the gateway connection table
func (c *Client) GetConnectionTable() ([]byte, error) {
	return c.SendMonitorCommand(MonCmdReadConnTbl)
}

// GetParameters retrieves gateway parameters
func (c *Client) GetParameters() ([]byte, error) {
	return c.SendMonitorCommand(MonCmdReadParameter)
}

// SendRaw sends raw bytes and receives response
func (c *Client) SendRaw(data []byte) ([]byte, error) {
	if c.conn == nil {
		return nil, fmt.Errorf("not connected")
	}
	return c.conn.SendRecv(data)
}

// Send sends a packet and receives response
func (c *Client) Send(pkt *Packet) (*Packet, error) {
	resp, err := c.SendRaw(pkt.Bytes())
	if err != nil {
		return nil, err
	}
	return ParsePacket(resp)
}

// GatewayInfo holds parsed gateway information
type GatewayInfo struct {
	Connected bool
	Version   byte
	Raw       []byte
}

// Probe attempts to connect and gather gateway info
func (c *Client) Probe() (*GatewayInfo, error) {
	info := &GatewayInfo{}

	if err := c.Connect(); err != nil {
		return info, err
	}
	defer c.Close()

	info.Connected = true

	// Try check gateway
	if err := c.CheckGateway(); err != nil {
		return info, fmt.Errorf("gateway check failed: %w", err)
	}

	info.Version = c.version

	return info, nil
}

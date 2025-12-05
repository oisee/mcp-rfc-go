// Package sapni implements the SAP Network Interface (NI) protocol layer.
// NI is a simple length-prefixed transport protocol used by SAP systems.
package sapni

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"
)

const (
	// HeaderSize is the size of the NI length header
	HeaderSize = 4

	// MaxPacketSize is the maximum allowed packet size
	MaxPacketSize = 10 * 1024 * 1024 // 10MB
)

var (
	// NI_PING is the keep-alive request message
	NI_PING = []byte("NI_PING\x00")

	// NI_PONG is the keep-alive response message
	NI_PONG = []byte("NI_PONG\x00")
)

// Packet represents an SAP NI packet with length-prefixed payload
type Packet struct {
	Payload []byte
}

// NewPacket creates a new NI packet with the given payload
func NewPacket(payload []byte) *Packet {
	return &Packet{Payload: payload}
}

// Bytes returns the complete packet bytes including length header
func (p *Packet) Bytes() []byte {
	buf := make([]byte, HeaderSize+len(p.Payload))
	binary.BigEndian.PutUint32(buf[:HeaderSize], uint32(len(p.Payload)))
	copy(buf[HeaderSize:], p.Payload)
	return buf
}

// Conn wraps a net.Conn with SAP NI protocol handling
type Conn struct {
	conn         net.Conn
	keepAlive    bool
	readTimeout  time.Duration
	writeTimeout time.Duration
}

// NewConn creates a new NI connection wrapper
func NewConn(conn net.Conn) *Conn {
	return &Conn{
		conn:         conn,
		keepAlive:    true,
		readTimeout:  30 * time.Second,
		writeTimeout: 30 * time.Second,
	}
}

// Dial connects to an SAP NI service
func Dial(host string, port int) (*Conn, error) {
	addr := fmt.Sprintf("%s:%d", host, port)
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to %s: %w", addr, err)
	}
	return NewConn(conn), nil
}

// SetKeepAlive enables or disables automatic keep-alive handling
func (c *Conn) SetKeepAlive(enabled bool) {
	c.keepAlive = enabled
}

// SetReadTimeout sets the read timeout
func (c *Conn) SetReadTimeout(d time.Duration) {
	c.readTimeout = d
}

// SetWriteTimeout sets the write timeout
func (c *Conn) SetWriteTimeout(d time.Duration) {
	c.writeTimeout = d
}

// Send sends an NI packet
func (c *Conn) Send(payload []byte) error {
	if c.writeTimeout > 0 {
		c.conn.SetWriteDeadline(time.Now().Add(c.writeTimeout))
	}

	packet := NewPacket(payload)
	_, err := c.conn.Write(packet.Bytes())
	return err
}

// Recv receives an NI packet
func (c *Conn) Recv() ([]byte, error) {
	for {
		if c.readTimeout > 0 {
			c.conn.SetReadDeadline(time.Now().Add(c.readTimeout))
		}

		// Read the 4-byte length header
		header := make([]byte, HeaderSize)
		if _, err := io.ReadFull(c.conn, header); err != nil {
			return nil, fmt.Errorf("failed to read NI header: %w", err)
		}

		length := binary.BigEndian.Uint32(header)
		if length > MaxPacketSize {
			return nil, fmt.Errorf("packet too large: %d bytes", length)
		}

		// Read the payload
		payload := make([]byte, length)
		if _, err := io.ReadFull(c.conn, payload); err != nil {
			return nil, fmt.Errorf("failed to read NI payload: %w", err)
		}

		// Handle keep-alive if enabled
		if c.keepAlive && len(payload) == len(NI_PING) {
			if string(payload) == string(NI_PING) {
				// Respond to ping with pong
				if err := c.Send(NI_PONG); err != nil {
					return nil, fmt.Errorf("failed to send NI_PONG: %w", err)
				}
				continue // Read next packet
			}
		}

		return payload, nil
	}
}

// SendRecv sends a packet and waits for response
func (c *Conn) SendRecv(payload []byte) ([]byte, error) {
	if err := c.Send(payload); err != nil {
		return nil, err
	}
	return c.Recv()
}

// Close closes the connection
func (c *Conn) Close() error {
	return c.conn.Close()
}

// RemoteAddr returns the remote address
func (c *Conn) RemoteAddr() net.Addr {
	return c.conn.RemoteAddr()
}

// LocalAddr returns the local address
func (c *Conn) LocalAddr() net.Addr {
	return c.conn.LocalAddr()
}

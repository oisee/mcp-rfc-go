package saprfc

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
)

// Packet represents an SAP RFC packet
type Packet struct {
	Version byte
	ReqType byte // For versions 1-3
	FuncType byte // For version 6

	// Version 3 GW_NORMAL_CLIENT fields
	Address         net.IP
	Service         string
	Codepage        string
	LU              string
	TP              string
	ConversationID  string
	APPCHeaderVer   byte
	AcceptInfo      byte
	Idx             int16
	Address6        net.IP
	RC              int32
	EchoData        byte

	// Monitor command (when req_type = GW_SEND_CMD)
	Cmd byte

	// Raw data for unparsed parts
	Raw []byte
}

// NewCheckGatewayPacket creates a CHECK_GATEWAY request packet
func NewCheckGatewayPacket(version byte) *Packet {
	return &Packet{
		Version: version,
		ReqType: ReqTypeCheckGateway,
	}
}

// NewNormalClientPacket creates a GW_NORMAL_CLIENT connection packet
func NewNormalClientPacket(opts ...ClientOption) *Packet {
	p := &Packet{
		Version:       VersionV3,
		ReqType:       ReqTypeNormalClient,
		Codepage:      "1100",
		APPCHeaderVer: 6,
		AcceptInfo:    AcceptEInfo | AcceptPing | AcceptCodePage | AcceptExtInitOpt | AcceptGWDistTrace,
		Idx:           -1,
	}
	for _, opt := range opts {
		opt(p)
	}
	return p
}

// ClientOption is a functional option for configuring packets
type ClientOption func(*Packet)

// WithAddress sets the IP address
func WithAddress(ip net.IP) ClientOption {
	return func(p *Packet) {
		p.Address = ip
	}
}

// WithService sets the service name
func WithService(service string) ClientOption {
	return func(p *Packet) {
		p.Service = service
	}
}

// WithLU sets the logical unit name
func WithLU(lu string) ClientOption {
	return func(p *Packet) {
		p.LU = lu
	}
}

// WithTP sets the transaction program name
func WithTP(tp string) ClientOption {
	return func(p *Packet) {
		p.TP = tp
	}
}

// NewMonitorCmdPacket creates a monitor command packet
func NewMonitorCmdPacket(version byte, cmd byte) *Packet {
	return &Packet{
		Version: version,
		ReqType: ReqTypeSendCmd,
		Cmd:     cmd,
	}
}

// Bytes serializes the packet to bytes
func (p *Packet) Bytes() []byte {
	var buf bytes.Buffer

	buf.WriteByte(p.Version)

	if p.Version == VersionV6 {
		buf.WriteByte(p.FuncType)
		// APPC layer - simplified for now
		buf.Write(p.Raw)
		return buf.Bytes()
	}

	buf.WriteByte(p.ReqType)

	switch p.ReqType {
	case ReqTypeNormalClient:
		p.writeNormalClient(&buf)
	case ReqTypeSendCmd:
		p.writeMonitorCmd(&buf)
	case ReqTypeCheckGateway:
		p.writeCheckGateway(&buf)
	default:
		// Write padding based on version
		if p.Version < VersionV3 {
			buf.Write(make([]byte, 62))
		} else {
			buf.Write(make([]byte, 134))
		}
	}

	return buf.Bytes()
}

func (p *Packet) writeCheckGateway(buf *bytes.Buffer) {
	// Padding for CHECK_GATEWAY
	if p.Version < VersionV3 {
		buf.Write(make([]byte, 62))
	} else {
		buf.Write(make([]byte, 134))
	}
}

func (p *Packet) writeNormalClient(buf *bytes.Buffer) {
	// Address (4 bytes)
	if p.Address != nil && p.Address.To4() != nil {
		buf.Write(p.Address.To4())
	} else {
		buf.Write(make([]byte, 4))
	}

	// padd1 (4 bytes)
	buf.Write(make([]byte, 4))

	// Service (10 bytes, padded)
	service := make([]byte, 10)
	copy(service, p.Service)
	buf.Write(service)

	// Codepage (4 bytes)
	codepage := make([]byte, 4)
	copy(codepage, p.Codepage)
	buf.Write(codepage)

	// padd2 (6 bytes)
	buf.Write(make([]byte, 6))

	// LU (8 bytes, padded)
	lu := make([]byte, 8)
	copy(lu, p.LU)
	buf.Write(lu)

	// TP (8 bytes, padded)
	tp := make([]byte, 8)
	copy(tp, p.TP)
	buf.Write(tp)

	// Conversation ID (8 bytes)
	convID := make([]byte, 8)
	copy(convID, p.ConversationID)
	buf.Write(convID)

	// APPC header version (1 byte)
	buf.WriteByte(p.APPCHeaderVer)

	// Accept info (1 byte)
	buf.WriteByte(p.AcceptInfo)

	// Idx (2 bytes, signed short, big-endian)
	binary.Write(buf, binary.BigEndian, p.Idx)

	// Version 3 specific: IPv6 address (16 bytes)
	if p.Version == VersionV3 {
		if p.Address6 != nil {
			buf.Write(p.Address6.To16())
		} else {
			buf.Write(make([]byte, 16))
		}
	}

	// RC (4 bytes)
	binary.Write(buf, binary.BigEndian, p.RC)

	// Echo data (1 byte)
	buf.WriteByte(p.EchoData)

	// Filler (1 byte)
	buf.WriteByte(0)
}

func (p *Packet) writeMonitorCmd(buf *bytes.Buffer) {
	buf.WriteByte(p.Cmd)

	// Padding
	if p.Version < VersionV3 {
		buf.Write(make([]byte, 61))
	} else {
		buf.Write(make([]byte, 133))
	}
}

// ParsePacket parses bytes into an RFC packet
func ParsePacket(data []byte) (*Packet, error) {
	if len(data) < 2 {
		return nil, fmt.Errorf("packet too short: %d bytes", len(data))
	}

	p := &Packet{
		Version: data[0],
		Raw:     data,
	}

	if p.Version == VersionV6 {
		p.FuncType = data[1]
		return p, nil
	}

	p.ReqType = data[1]

	// Parse based on request type
	switch p.ReqType {
	case ReqTypeNormalClient:
		if err := p.parseNormalClient(data[2:]); err != nil {
			return p, err
		}
	case ReqTypeSendCmd:
		if len(data) > 2 {
			p.Cmd = data[2]
		}
	}

	return p, nil
}

func (p *Packet) parseNormalClient(data []byte) error {
	if len(data) < 54 {
		return fmt.Errorf("normal client packet too short")
	}

	// Address (4 bytes)
	p.Address = net.IP(data[0:4])

	// Skip padd1 (4 bytes)
	offset := 8

	// Service (10 bytes)
	p.Service = string(bytes.TrimRight(data[offset:offset+10], "\x00 "))
	offset += 10

	// Codepage (4 bytes)
	p.Codepage = string(bytes.TrimRight(data[offset:offset+4], "\x00 "))
	offset += 4

	// Skip padd2 (6 bytes)
	offset += 6

	// LU (8 bytes)
	p.LU = string(bytes.TrimRight(data[offset:offset+8], "\x00 "))
	offset += 8

	// TP (8 bytes)
	p.TP = string(bytes.TrimRight(data[offset:offset+8], "\x00 "))
	offset += 8

	// Conversation ID (8 bytes)
	p.ConversationID = string(bytes.TrimRight(data[offset:offset+8], "\x00 "))
	offset += 8

	// APPC header version
	p.APPCHeaderVer = data[offset]
	offset++

	// Accept info
	p.AcceptInfo = data[offset]
	offset++

	// Idx
	p.Idx = int16(binary.BigEndian.Uint16(data[offset : offset+2]))
	offset += 2

	// Version 3: IPv6
	if p.Version == VersionV3 && len(data) >= offset+16 {
		p.Address6 = net.IP(data[offset : offset+16])
		offset += 16
	}

	// RC
	if len(data) >= offset+4 {
		p.RC = int32(binary.BigEndian.Uint32(data[offset : offset+4]))
	}

	return nil
}

// String returns a string representation of the packet
func (p *Packet) String() string {
	if p.Version == VersionV6 {
		return fmt.Sprintf("RFC{ver=%d, func=%#02x}", p.Version, p.FuncType)
	}

	reqName := ReqTypeNames[p.ReqType]
	if reqName == "" {
		reqName = fmt.Sprintf("%#02x", p.ReqType)
	}

	if p.ReqType == ReqTypeSendCmd {
		cmdName := MonCmdNames[p.Cmd]
		if cmdName == "" {
			cmdName = fmt.Sprintf("%#02x", p.Cmd)
		}
		return fmt.Sprintf("RFC{ver=%d, req=%s, cmd=%s}", p.Version, reqName, cmdName)
	}

	return fmt.Sprintf("RFC{ver=%d, req=%s}", p.Version, reqName)
}

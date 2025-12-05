// rfcping - Test RFC connectivity to SAP Gateway
package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/alice/mcp-rfc-go/pkg/sapni"
	"github.com/alice/mcp-rfc-go/pkg/saprfc"
)

func main() {
	host := flag.String("host", "", "SAP host address")
	port := flag.Int("port", 3300, "Gateway port (default: 3300 for instance 00)")
	version := flag.Int("version", 3, "Protocol version (1-3)")
	cmd := flag.String("cmd", "check", "Command: check, register, noop, info, params, conn, probe")
	verbose := flag.Bool("v", false, "Verbose output")
	timeout := flag.Int("timeout", 5, "Read timeout in seconds")

	flag.Parse()

	if *host == "" {
		fmt.Fprintf(os.Stderr, "Usage: rfcping -host <host> [-port <port>] [-cmd <command>]\n")
		fmt.Fprintf(os.Stderr, "\nCommands:\n")
		fmt.Fprintf(os.Stderr, "  check    - Check gateway connectivity (default)\n")
		fmt.Fprintf(os.Stderr, "  register - Register as normal client\n")
		fmt.Fprintf(os.Stderr, "  noop     - Send NOOP command (after registration)\n")
		fmt.Fprintf(os.Stderr, "  info     - Get gateway info (after registration)\n")
		fmt.Fprintf(os.Stderr, "  params   - Get gateway parameters (after registration)\n")
		fmt.Fprintf(os.Stderr, "  conn     - Get connection table (after registration)\n")
		fmt.Fprintf(os.Stderr, "  probe    - Scan common SAP ports\n")
		os.Exit(1)
	}

	if *cmd == "probe" {
		probePorts(*host)
		return
	}

	fmt.Printf("Connecting to %s:%d (version %d)...\n", *host, *port, *version)

	conn, err := sapni.Dial(*host, *port)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Connection failed: %v\n", err)
		os.Exit(1)
	}
	defer conn.Close()

	conn.SetReadTimeout(time.Duration(*timeout) * time.Second)
	fmt.Printf("Connected to %s\n", conn.RemoteAddr())

	switch *cmd {
	case "check":
		// Just try to register as client to check if gateway is alive
		localAddr := conn.LocalAddr().(*net.TCPAddr)
		pkt := saprfc.NewNormalClientPacket(
			saprfc.WithAddress(localAddr.IP),
			saprfc.WithService("sapgw00"),
			saprfc.WithLU("RFCCHECK"),
			saprfc.WithTP("RFCPING"),
		)

		if err := conn.Send(pkt.Bytes()); err != nil {
			fmt.Fprintf(os.Stderr, "Send failed: %v\n", err)
			os.Exit(1)
		}

		resp, err := conn.Recv()
		if err != nil {
			fmt.Printf("Gateway not responding: %v\n", err)
			os.Exit(1)
		}

		fmt.Printf("Gateway is alive! Response: %d bytes\n", len(resp))
		if *verbose {
			printResponse(resp, true)
		}

	case "register":
		// Register as a normal client
		localAddr := conn.LocalAddr().(*net.TCPAddr)
		pkt := saprfc.NewNormalClientPacket(
			saprfc.WithAddress(localAddr.IP),
			saprfc.WithService("sapgw00"),
			saprfc.WithLU("RFCTEST"),
			saprfc.WithTP("RFCPING"),
		)
		fmt.Printf("Sending: %s\n", pkt.String())
		if *verbose {
			fmt.Printf("Packet bytes:\n%s\n", hex.Dump(pkt.Bytes()))
		}

		if err := conn.Send(pkt.Bytes()); err != nil {
			fmt.Fprintf(os.Stderr, "Send failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Sent GW_NORMAL_CLIENT\n")

		resp, err := conn.Recv()
		if err != nil {
			fmt.Printf("No response: %v\n", err)
		} else {
			printResponse(resp, *verbose)
		}

	case "noop", "info", "params", "conn":
		// First register as client
		localAddr := conn.LocalAddr().(*net.TCPAddr)
		regPkt := saprfc.NewNormalClientPacket(
			saprfc.WithAddress(localAddr.IP),
			saprfc.WithService("sapgw00"),
			saprfc.WithLU("RFCMON"),
			saprfc.WithTP("RFCPING"),
		)

		if err := conn.Send(regPkt.Bytes()); err != nil {
			fmt.Fprintf(os.Stderr, "Registration failed: %v\n", err)
			os.Exit(1)
		}

		regResp, err := conn.Recv()
		if err != nil {
			fmt.Fprintf(os.Stderr, "Registration response failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Registered! Response: %d bytes\n", len(regResp))

		// Small delay
		time.Sleep(100 * time.Millisecond)

		// Now send the monitor command
		var monCmd byte
		var cmdName string
		switch *cmd {
		case "noop":
			monCmd = saprfc.MonCmdNoop
			cmdName = "NOOP"
		case "info":
			monCmd = saprfc.MonCmdGwInfo
			cmdName = "GW_INFO"
		case "params":
			monCmd = saprfc.MonCmdReadParameter
			cmdName = "READ_PARAMETER"
		case "conn":
			monCmd = saprfc.MonCmdReadConnTbl
			cmdName = "READ_CONN_TBL"
		}

		cmdPkt := saprfc.NewMonitorCmdPacket(byte(*version), monCmd)
		fmt.Printf("Sending %s command...\n", cmdName)
		if *verbose {
			fmt.Printf("Packet bytes:\n%s\n", hex.Dump(cmdPkt.Bytes()))
		}

		if err := conn.Send(cmdPkt.Bytes()); err != nil {
			fmt.Fprintf(os.Stderr, "Send command failed: %v\n", err)
			os.Exit(1)
		}

		// Try to read response
		resp, err := conn.Recv()
		if err != nil {
			fmt.Printf("No response: %v\n", err)
		} else {
			printResponse(resp, *verbose)
		}

	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n", *cmd)
		os.Exit(1)
	}
}

func probePorts(host string) {
	// Common SAP ports
	ports := []struct {
		port int
		desc string
	}{
		{3200, "Dispatcher (instance 00)"},
		{3300, "Gateway (instance 00)"},
		{3600, "Message Server (instance 00)"},
		{3201, "Dispatcher (instance 01)"},
		{3301, "Gateway (instance 01)"},
		{3299, "SAP Router"},
		{8000, "ICM HTTP"},
		{8443, "ICM HTTPS"},
		{50000, "ICM HTTP (Java)"},
		{50013, "Start Service HTTP"},
		{50014, "Start Service HTTPS"},
	}

	fmt.Printf("Probing SAP ports on %s...\n\n", host)

	for _, p := range ports {
		addr := fmt.Sprintf("%s:%d", host, p.port)
		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err == nil {
			fmt.Printf("  [OPEN] Port %d - %s\n", p.port, p.desc)
			conn.Close()
		} else {
			fmt.Printf("  [----] Port %d - %s\n", p.port, p.desc)
		}
	}

	fmt.Printf("\nTrying SAP Gateway protocol on open ports...\n\n")

	for _, p := range ports {
		conn, err := sapni.Dial(host, p.port)
		if err != nil {
			continue
		}
		conn.SetReadTimeout(2 * time.Second)

		// Try to register as client
		localAddr := conn.LocalAddr().(*net.TCPAddr)
		pkt := saprfc.NewNormalClientPacket(
			saprfc.WithAddress(localAddr.IP),
			saprfc.WithService("sapgw00"),
			saprfc.WithLU("PROBE"),
			saprfc.WithTP("PROBE"),
		)

		if err := conn.Send(pkt.Bytes()); err != nil {
			conn.Close()
			continue
		}

		resp, err := conn.Recv()
		conn.Close()

		if err == nil {
			fmt.Printf("  Port %d: RFC Gateway response (%d bytes)\n", p.port, len(resp))
			if len(resp) >= 2 {
				fmt.Printf("    Version: %d, Type: %#02x\n", resp[0], resp[1])
			}
		} else {
			fmt.Printf("  Port %d: Connection accepted, protocol mismatch or timeout\n", p.port)
		}
	}
}

func printResponse(data []byte, verbose bool) {
	fmt.Printf("Response: %d bytes\n", len(data))

	if len(data) >= 2 {
		pkt, err := saprfc.ParsePacket(data)
		if err == nil {
			fmt.Printf("Packet: %s\n", pkt.String())
		}
	}

	if verbose && len(data) > 0 {
		fmt.Printf("Hex dump:\n%s\n", hex.Dump(data))
	}

	// Try to print as text (filter printable chars)
	if len(data) > 2 {
		printable := make([]byte, 0, len(data))
		for _, b := range data[2:] {
			if b >= 32 && b < 127 {
				printable = append(printable, b)
			} else if b == '\n' || b == '\r' || b == '\t' {
				printable = append(printable, b)
			} else if len(printable) > 0 && printable[len(printable)-1] != ' ' {
				printable = append(printable, ' ')
			}
		}
		if len(printable) > 0 {
			fmt.Printf("Text content:\n%s\n", string(printable))
		}
	}
}

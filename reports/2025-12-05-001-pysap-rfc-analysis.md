# OWASP pysap RFC Protocol Analysis

**Date:** 2025-12-05
**Report ID:** 001
**Topic:** pysap RFC Implementation Analysis for Go Reimplementation
**Source:** https://github.com/OWASP/pysap

## Executive Summary

pysap is a Python 2 library (with Python 3 port in progress) for crafting SAP network protocol packets. It provides low-level protocol dissection and construction capabilities using Scapy. This report analyzes its RFC implementation to guide a native Go reimplementation.

## Repository Overview

- **Version:** 0.1.20.dev0
- **License:** GPLv2
- **Original Authors:** Martin Gallo (SecureAuth), contributed to OWASP CBAS project
- **Primary Use:** Security research and protocol analysis

## Architecture

### Protocol Stack

```
┌─────────────────────────────────────────┐
│              Application                │
│  (RFC Function Calls, Parameters)       │
├─────────────────────────────────────────┤
│            SAPRFC Layer                 │
│  (CPIC, APPC, Function Types)           │
├─────────────────────────────────────────┤
│           SAPRouter Layer               │
│  (Optional routing through SAP Router)  │
├─────────────────────────────────────────┤
│            SAPNI Layer                  │
│  (Network Interface - Length-prefixed)  │
├─────────────────────────────────────────┤
│              TCP/IP                     │
└─────────────────────────────────────────┘
```

### Key Files

| File | Purpose | Lines |
|------|---------|-------|
| `pysap/SAPRFC.py` | RFC protocol packets and structures | ~920 |
| `pysap/SAPNI.py` | Network Interface layer (transport) | ~485 |
| `pysap/SAPRouter.py` | SAP Router protocol | ~1000+ |
| `pysap/utils/fields.py` | Custom Scapy field types | ~375 |

## SAPNI (Network Interface) Layer

### Protocol Structure

Every SAP NI message has a simple header:

```
┌────────────────────────────────────────┐
│  Length (4 bytes, big-endian uint32)   │
├────────────────────────────────────────┤
│           Payload (variable)           │
└────────────────────────────────────────┘
```

### Go Implementation Considerations

```go
type SAPNIPacket struct {
    Length  uint32  // Big-endian network byte order
    Payload []byte
}

// Read a SAPNI packet
func ReadNIPacket(conn net.Conn) (*SAPNIPacket, error) {
    // 1. Read 4-byte length header
    // 2. Read payload based on length
    // 3. Handle keep-alive (NI_PING/NI_PONG)
}
```

### Keep-Alive Handling

- **NI_PING:** `"NI_PING\x00"` (8 bytes)
- **NI_PONG:** `"NI_PONG\x00"` (8 bytes)

The client should respond to NI_PING with NI_PONG to maintain connection.

## SAPRFC Layer

### Request Types (`req_type` field)

| Value | Name | Description |
|-------|------|-------------|
| 0x00 | GW_UNDEF_TYPE | Undefined |
| 0x01 | CHECK_GATEWAY | Check gateway availability |
| 0x02 | GW_CONNECT_GWWP | Connect to gateway work process |
| 0x03 | GW_NORMAL_CLIENT | Normal client connection |
| 0x04 | GW_REMOTE_GATEWAY | Remote gateway |
| 0x09 | GW_SEND_CMD | Monitor command |
| 0x0b | GW_REGISTER_TP | Register transaction program |
| 0x0c | GW_UNREGISTER_TP | Unregister transaction program |

### Function Types (`func_type` for version 0x06)

| Value | Name | Description |
|-------|------|-------------|
| 0x01 | F_INITIALIZE_CONVERSATION | Init conversation |
| 0x05 | F_ALLOCATE | Allocate resources |
| 0x07 | F_SEND_DATA | Send data |
| 0x09 | F_RECEIVE | Receive data |
| 0x0b | F_DEALLOCATE | Deallocate resources |
| 0xc9 | F_SAP_ALLOCATE | SAP allocate |
| 0xca | F_SAP_INIT | SAP init |
| 0xcb | F_SAP_SEND | SAP send |
| 0xcd | F_SAP_SYNC | SAP sync |
| 0xce | F_SAP_PING | SAP ping |
| 0xcf | F_SAP_REGTP | Register TP |
| 0xd0 | F_SAP_UNREGTP | Unregister TP |

### SAPRFC Packet Structure (Version 3, GW_NORMAL_CLIENT)

```
Offset  Size  Field              Description
------  ----  -----              -----------
0       1     version            Protocol version (1-3)
1       1     req_type           Request type
2       4     address            IPv4 address
6       4     padd1              Padding
10      10    service            Service name (padded)
20      4     codepage           Code page (e.g., "1100")
24      6     padd2              Padding
30      8     lu                 Logical unit name
38      8     tp                 Transaction program
46      8     conversation_id    Conversation ID
54      1     appc_header_ver    APPC header version
55      1     accept_info        Accept info flags
56      2     idx                Index (signed short)
58      16    address6           IPv6 address (v3 only)
74      4     rc                 Return code
78      1     echo_data          Echo data
79      1     filler             Filler
```

### APPC Layer (Version 0x06)

Version 6 introduces a more complex APPC-based structure:

```
Offset  Size  Field              Description
------  ----  -----              -----------
0       1     version            0x06
1       1     func_type          Function type
2       1     protocol           Protocol (0x03 = CPIC)
3       1     mode               Mode
4       2     uid                User ID
6       2     gw_id              Gateway ID
8       2     err_len            Error length
10      1     info2              Info flags 2
11      1     trace_level        Trace level
12      4     time               Time
16      1     info3              Info flags 3
17      4     timeout            Timeout (signed)
21      1     info4              Info flags 4
22      4     seq_no             Sequence number
26      2     sap_param_len      SAP param length
28      1     padd_appc          Padding
29      2     info                Info flags
31      1     vector             Function vector flags
32      4     appc_rc            APPC return code
36      4     sap_rc             SAP return code
40      8     conv_id            Conversation ID
...     ...   ...                Extended fields (conditional)
```

### Info Flags

**info2 flags:**
- `WITH_LONG_LU_NAME`
- `GW_IMMEDIATE`
- `GW_SNC_ACTIVE`
- `GW_WAIT_LOOK_UP`
- `SNC_INIT_PHASE`
- `GW_STATELESS`

**info3 flags:**
- `GW_WITH_CODE_PAGE`
- `GW_ASYNC_RFC`
- `GW_CANCEL_HARD`
- `GW_CANCEL_SOFT`
- `GW_WITH_GUI_TIMEOUT`
- `GW_TERMIO_ERROR`
- `GW_EXTENDED_INIT_OPTIONS`
- `GW_DIST_TRACE`

**vector flags:**
- `F_V_INITIALIZE_CONVERSATION`
- `F_V_ALLOCATE`
- `F_V_SEND_DATA`
- `F_V_RECEIVE`
- `F_V_FLUSH`

## CPIC Protocol Structures

### CPIC Padding Markers

The CPIC layer uses 4-byte padding markers to delimit fields:

```go
var CPICPaddings = map[string][]byte{
    "start":           {0x01, 0x01, 0x00, 0x08},
    "ip":              {0x01, 0x06, 0x00, 0x07},
    "host_sid_inbr":   {0x00, 0x18, 0x00, 0x08},
    "rfc_type":        {0x00, 0x08, 0x00, 0x11},
    "kernel1":         {0x00, 0x11, 0x00, 0x13},
    "kernel2":         {0x00, 0x13, 0x00, 0x12},
    "dest":            {0x00, 0x12, 0x00, 0x06},
    "program":         {0x00, 0x06, 0x01, 0x30},
    "username1":       {0x01, 0x30, 0x01, 0x11},
    "convid_label":    {0x01, 0x36, 0x05, 0x02},
    "RFC_f":           {0x00, 0x0b, 0x01, 0x02},
    "th_struct":       {0x05, 0x03, 0x01, 0x31},
    "suff":            {0x03, 0x02, 0x01, 0x04},
    "end":             {0x01, 0x04, 0xff, 0xff},
}
```

### CPIC Field Format

Each CPIC field follows this pattern:
```
┌──────────────────┬──────────────────┬────────────────┐
│ Padding (4 bytes)│ Length (2 bytes) │ Data (variable)│
└──────────────────┴──────────────────┴────────────────┘
```

### Key CPIC Fields

| Field | Description |
|-------|-------------|
| cpic_ip | Client IP address |
| cpic_host_sid_inbr | Host SID and instance number |
| cpic_rfc_type | RFC connection type |
| cpic_kernel1, kernel2, kernel3 | Kernel version info |
| cpic_dest | Destination |
| cpic_program | Program name |
| cpic_username1, username2 | Username |
| cpic_cli_nbr1, cli_nbr2 | Client number |
| cpic_RFC_f | RFC function name |
| cpic_th_struct | TH structure |

## Extended Structures

### SAPRFCDTStruct (DT Structure)

Used for setting up started programs:

```go
type SAPRFCDTStruct struct {
    Version          uint8    // 0x60
    Padd1            [8]byte
    RootID           [16]byte
    ConnID           [16]byte
    ConnIDSuff       uint32
    Timeout          int32    // -1 = no timeout
    KeepaliveTimeout int32
    ExportTrace      uint8
    StartType        uint8    // 0=DEFAULT, 1=REMOTE_SHELL, 2=REXEC, 3=DISABLED, 4=SECURE_SHELL
    NetProtocol      uint8
    LocalAddrV6      [16]byte // IPv6 address
    LongLU           [128]byte
    Padd3            [16]byte
    User             [12]byte
    // ... more padding and fields
    AddrIPv4         [4]byte
    LongTP           [64]byte
}
```

### SAPRFCTHStruct (Transaction Header)

```go
type SAPRFCTHStruct struct {
    Eyec1      [4]byte  // "*TH*"
    Version    uint8    // 3
    Len        uint16   // 230
    TraceFlag  uint16
    SysID      [32]byte
    Service    uint16   // 1
    UserID     [32]byte // "SAP*"
    Action     [40]byte
    PreSysID   [32]byte
    ActType    uint16
    ID         [35]byte
    // ... CPIC params and more
    Eyec2      [4]byte  // "*TH*"
}
```

## RFC Connection Types

| Value | Name | Description |
|-------|------|-------------|
| 0x32 | R_2_CONN | R/2 connection |
| 0x33 | ABAP_CONN | ABAP connection |
| 0x49 | INTERNAL_CONN | Internal connection |
| 0x4c | LOGIC_CONN | Logic connection |
| 0x4d | CMC_CONN | CMC connection |
| 0x53 | SNA_CPIC_CONN | SNA CPIC connection |
| 0x54 | TCP_CONN | TCP connection |
| 0x58 | ABAP_DRIVER_CONN | ABAP driver connection |

## APPC Return Codes

| Value | Name |
|-------|------|
| 0x00 | CM_OK |
| 0x01 | CM_ALLOCATE_FAILURE_NO_RETRY |
| 0x02 | CM_ALLOCATE_FAILURE_RETRY |
| 0x06 | CM_SECURITY_NOT_VALID |
| 0x09 | CM_TPN_NOT_RECOGNIZED |
| 0x12 | CM_DEALLOCATED_NORMAL |
| 0x13 | CM_PARAMETER_ERROR |
| 0x1c | CM_UNSUCCESSFUL |

## Compression

pysap includes a native C library (`pysapcompress/`) implementing SAP's compression algorithms:

- **LZC:** SAP's LZC compression
- **LZH:** SAP's LZH compression

Source files:
- `vpa106cslzc.cpp` - LZC implementation
- `vpa107cslzh.cpp` - LZH implementation
- `vpa108csulzh.cpp` - LZH decompression

For Go, consider:
1. Pure Go reimplementation
2. CGO wrapper around C code
3. Use of existing Go compression libraries if compatible

## SAP Router Integration

SAP Router allows tunneling through SAP network infrastructure. Route strings format:

```
/H/<hostname>/S/<service>/W/<password>
```

Example: `/H/saprouter.example.com/S/3299/W/secretpass/H/target.example.com/S/3300`

## Connection Flow

### Typical RFC Call Sequence

1. **TCP Connect** to gateway (port 33XX where XX is instance number)
2. **NI Layer:** Send/receive length-prefixed packets
3. **Gateway Check:** Send `CHECK_GATEWAY` request (req_type=0x01)
4. **Client Connect:** Send `GW_NORMAL_CLIENT` request (req_type=0x03)
5. **APPC Init:** Send version 0x06 packet with `F_SAP_INIT`
6. **Function Call:** Send CPIC structure with RFC function name
7. **Receive Response:** Handle response data
8. **Deallocate:** Clean up resources

### Gateway Monitor Commands

| Value | Command | Description |
|-------|---------|-------------|
| 0x01 | NOOP | No operation |
| 0x02 | DELETE_CONN | Delete connection |
| 0x08 | READ_SEC_INFO | Read security info |
| 0x0a | READ_GWSYS_TBL | Read gateway system table |
| 0x0b | READ_CONN_TBL | Read connection table |
| 0x14 | READ_PARAMETER | Read parameter |
| 0x2b | CHANGE_PARAMETER | Change parameter |

## Go Implementation Recommendations

### Package Structure

```
mcp-rfc-go/
├── pkg/
│   ├── sapni/           # Network Interface layer
│   │   ├── packet.go
│   │   ├── stream.go
│   │   └── keepalive.go
│   ├── saprfc/          # RFC protocol
│   │   ├── types.go     # Constants and types
│   │   ├── packet.go    # Packet structures
│   │   ├── appc.go      # APPC layer
│   │   └── cpic.go      # CPIC structures
│   ├── saprouter/       # Router protocol (optional)
│   └── compress/        # Compression algorithms
├── internal/
│   └── fields/          # Binary field helpers
└── cmd/
    └── rfcping/         # Example tool
```

### Key Go Patterns

1. **Binary Protocol Handling:**
   ```go
   import "encoding/binary"

   // Use struct tags or manual encoding
   type SAPNIPacket struct {
       Length  uint32
       Payload []byte
   }

   func (p *SAPNIPacket) WriteTo(w io.Writer) (int64, error) {
       binary.BigEndian.PutUint32(buf[:4], p.Length)
       // ...
   }
   ```

2. **Conditional Fields:**
   Use interfaces or functional options pattern for conditional packet fields.

3. **Connection State:**
   ```go
   type RFCConnection struct {
       conn       net.Conn
       version    uint8
       convID     [8]byte
       keepalive  bool
       // ...
   }
   ```

## Security Considerations

1. **No SNC Support Initially:** pysap has partial SNC support; consider this optional
2. **Password Handling:** Route string passwords are plaintext
3. **Input Validation:** Validate all incoming packet lengths and field values
4. **Buffer Handling:** Be careful with length fields to prevent buffer overflows

## References

- OWASP pysap: https://github.com/OWASP/pysap
- pysap Documentation: https://pysap.readthedocs.io/
- SAP Gateway Monitor: SAP Note 64016
- SAP Router: SAP Note 63342

## Appendix: Port Numbers

| Service | Default Port | Pattern |
|---------|-------------|---------|
| Gateway | 3300 | 33XX (XX = instance) |
| Message Server | 3600 | 36XX |
| Dispatcher | 3200 | 32XX |
| Router | 3299 | Fixed |

// Package saprfc implements the SAP Remote Function Call (RFC) protocol.
package saprfc

// Protocol versions
const (
	VersionV1 = 1
	VersionV2 = 2
	VersionV3 = 3 // Current external version
	VersionV6 = 6 // APPC version for function calls
)

// Request types (req_type field)
const (
	ReqTypeUndefined         = 0x00 // GW_UNDEF_TYPE
	ReqTypeCheckGateway      = 0x01 // CHECK_GATEWAY
	ReqTypeConnectGWWP       = 0x02 // GW_CONNECT_GWWP
	ReqTypeNormalClient      = 0x03 // GW_NORMAL_CLIENT
	ReqTypeRemoteGateway     = 0x04 // GW_REMOTE_GATEWAY
	ReqTypeStopGateway       = 0x05 // STOP_GATEWAY
	ReqTypeLocalR3           = 0x06 // GW_LOCAL_R3
	ReqTypeSendInternalError = 0x07 // GW_SEND_INTERNAL_ERROR
	ReqTypeSendInfo          = 0x08 // GW_SEND_INFO
	ReqTypeSendCmd           = 0x09 // GW_SEND_CMD (Monitor command)
	ReqTypeWorkProcessDied   = 0x0a // GW_WORKPROCESS_DIED
	ReqTypeRegisterTP        = 0x0b // GW_REGISTER_TP
	ReqTypeUnregisterTP      = 0x0c // GW_UNREGISTER_TP
	ReqTypeConnectDisp       = 0x0d // GW_CONNECT_DISP
	ReqTypeGetNoRegisterTP   = 0x0e // GW_GET_NO_REGISTER_TP
	ReqTypeSAPWPClient       = 0x0f // GW_SAP_WP_CLIENT
	ReqTypeCancelRegisterTP  = 0x10 // GW_CANCEL_REGISTER_TP
	ReqTypeFromRemoteGateway = 0x11 // GW_FROM_REMOTE_GATEWAY
	ReqTypeContainerReceived = 0x12 // GW_CONTAINER_RECEIVED
)

// ReqTypeNames maps request types to their names
var ReqTypeNames = map[byte]string{
	ReqTypeUndefined:         "GW_UNDEF_TYPE",
	ReqTypeCheckGateway:      "CHECK_GATEWAY",
	ReqTypeConnectGWWP:       "GW_CONNECT_GWWP",
	ReqTypeNormalClient:      "GW_NORMAL_CLIENT",
	ReqTypeRemoteGateway:     "GW_REMOTE_GATEWAY",
	ReqTypeStopGateway:       "STOP_GATEWAY",
	ReqTypeLocalR3:           "GW_LOCAL_R3",
	ReqTypeSendInternalError: "GW_SEND_INTERNAL_ERROR",
	ReqTypeSendInfo:          "GW_SEND_INFO",
	ReqTypeSendCmd:           "GW_SEND_CMD",
	ReqTypeWorkProcessDied:   "GW_WORKPROCESS_DIED",
	ReqTypeRegisterTP:        "GW_REGISTER_TP",
	ReqTypeUnregisterTP:      "GW_UNREGISTER_TP",
	ReqTypeConnectDisp:       "GW_CONNECT_DISP",
	ReqTypeGetNoRegisterTP:   "GW_GET_NO_REGISTER_TP",
	ReqTypeSAPWPClient:       "GW_SAP_WP_CLIENT",
	ReqTypeCancelRegisterTP:  "GW_CANCEL_REGISTER_TP",
	ReqTypeFromRemoteGateway: "GW_FROM_REMOTE_GATEWAY",
	ReqTypeContainerReceived: "GW_CONTAINER_RECEIVED",
}

// Function types (func_type field for version 6)
const (
	FuncNoRequest              = 0x00
	FuncInitConversation       = 0x01 // F_INITIALIZE_CONVERSATION
	FuncAcceptConversation     = 0x03 // F_ACCEPT_CONVERSATION
	FuncAllocate               = 0x05 // F_ALLOCATE
	FuncSendData               = 0x07 // F_SEND_DATA
	FuncASendData              = 0x08 // F_ASEND_DATA
	FuncReceive                = 0x09 // F_RECEIVE
	FuncAReceive               = 0x0a // F_ARECEIVE
	FuncDeallocate             = 0x0b // F_DEALLOCATE
	FuncSetTPName              = 0x0d // F_SET_TP_NAME
	FuncSetPartnerLUName       = 0x0f // F_SET_PARTNER_LU_NAME
	FuncSetSecurityPassword    = 0x11 // F_SET_SECURITY_PASSWORD
	FuncSetSecurityUserID      = 0x13 // F_SET_SECURITY_USER_ID
	FuncSetSecurityType        = 0x15 // F_SET_SECURITY_TYPE
	FuncSetConversationType    = 0x17 // F_SET_CONVERSATION_TYPE
	FuncExtractTPName          = 0x19 // F_EXTRACT_TP_NAME
	FuncFlush                  = 0x1b // F_FLUSH
	FuncSAPAllocate            = 0xc9 // F_SAP_ALLOCATE
	FuncSAPInit                = 0xca // F_SAP_INIT
	FuncSAPSend                = 0xcb // F_SAP_SEND
	FuncASAPSend               = 0xcc // F_ASAP_SEND
	FuncSAPSync                = 0xcd // F_SAP_SYNC
	FuncSAPPing                = 0xce // F_SAP_PING
	FuncSAPRegTP               = 0xcf // F_SAP_REGTP
	FuncSAPUnregTP             = 0xd0 // F_SAP_UNREGTP
	FuncSAPAccpTP              = 0xd1 // F_SAP_ACCPTP
	FuncSAPUnaccpTP            = 0xd2 // F_SAP_UNACCPTP
	FuncSAPCancTP              = 0xd3 // F_SAP_CANCTP
	FuncSAPSetUID              = 0xd4 // F_SAP_SET_UID
	FuncSAPCancel              = 0xd5 // F_SAP_CANCEL
	FuncSAPCanceled            = 0xd6 // F_SAP_CANCELED
	FuncSAPStopStreaming       = 0xd7 // F_SAP_STOP_STREAMING
	FuncSAPContStreaming       = 0xd8 // F_SAP_CONT_STREAMING
)

// Monitor commands (cmd field when req_type = GW_SEND_CMD)
const (
	MonCmdNoop             = 0x01
	MonCmdDeleteConn       = 0x02
	MonCmdCancelConn       = 0x03
	MonCmdRstSingleErrCnt  = 0x04
	MonCmdRstAllErrCnt     = 0x05
	MonCmdIncreaseTrace    = 0x06
	MonCmdDecreaseTrace    = 0x07
	MonCmdReadSecInfo      = 0x08
	MonCmdRefreshSecInfo   = 0x09
	MonCmdReadGwSysTbl     = 0x0a
	MonCmdReadConnTbl      = 0x0b
	MonCmdReadProcTbl      = 0x0c
	MonCmdReadConnAttr     = 0x0d
	MonCmdReadMemory       = 0x0e
	MonCmdReadReqBlk       = 0x0f
	MonCmdActStatistic     = 0x10
	MonCmdDeactStatistic   = 0x11
	MonCmdReadStatistic    = 0x12
	MonCmdResetStatistic   = 0x13
	MonCmdReadParameter    = 0x14
	MonCmdDumpNiBuffer     = 0x19
	MonCmdResetNiBuffer    = 0x20
	MonCmdActExtPgmTrace   = 0x21
	MonCmdDeactExtPgmTrace = 0x22
	MonCmdActConnTrace     = 0x23
	MonCmdDeactConnTrace   = 0x24
	MonCmdResetTrace       = 0x25
	MonCmdSuicide          = 0x26
	MonCmdReadSecInfo2     = 0x27
	MonCmdCancelRegTP      = 0x28
	MonCmdDump             = 0x29
	MonCmdReadGwSysTbl2    = 0x2a
	MonCmdChangeParameter  = 0x2b
	MonCmdGetConnPartner   = 0x2c
	MonCmdDeleteClient     = 0x2d
	MonCmdDeleteRemGW      = 0x2e
	MonCmdDisconnect       = 0x2f
	MonCmdEnableRestart    = 0x30
	MonCmdDisableRestart   = 0x31
	MonCmdNiTrace          = 0x32
	MonCmdCliInfo          = 0x33
	MonCmdGwInfo           = 0x34
	MonCmdConvidInfo       = 0x35
	MonCmdGetNoRegTP       = 0x36
	MonCmdCvInfo           = 0x37
	MonCmdSoKeepalive      = 0x38
	MonCmdReadConnTbl2     = 0x39
	MonCmdReadGwSysTbl3    = 0x40
	MonCmdReloadACL        = 0x41
)

// MonCmdNames maps monitor commands to their names
var MonCmdNames = map[byte]string{
	MonCmdNoop:             "NOOP",
	MonCmdDeleteConn:       "DELETE_CONN",
	MonCmdCancelConn:       "CANCEL_CONN",
	MonCmdReadSecInfo:      "READ_SEC_INFO",
	MonCmdReadGwSysTbl:     "READ_GWSYS_TBL",
	MonCmdReadConnTbl:      "READ_CONN_TBL",
	MonCmdReadParameter:    "READ_PARAMETER",
	MonCmdCliInfo:          "CLI_INFO",
	MonCmdGwInfo:           "GW_INFO",
	MonCmdReadConnTbl2:     "READ_CONN_TBL2",
	MonCmdReadGwSysTbl3:    "READ_GWSYS_TBL3",
}

// APPC protocol values
const (
	APPCProtocolCPIC = 0x03
)

// APPC return codes
const (
	APPC_CM_OK                       = 0x00
	APPC_CM_ALLOCATE_FAILURE_NO_RETRY = 0x01
	APPC_CM_ALLOCATE_FAILURE_RETRY    = 0x02
	APPC_CM_SECURITY_NOT_VALID        = 0x06
	APPC_CM_TPN_NOT_RECOGNIZED        = 0x09
	APPC_CM_DEALLOCATED_NORMAL        = 0x12
	APPC_CM_PARAMETER_ERROR           = 0x13
	APPC_CM_UNSUCCESSFUL              = 0x1c
)

// RFC connection types
const (
	RFCTypeR2Conn         = 0x32 // R_2_CONN
	RFCTypeABAPConn       = 0x33 // ABAP_CONN
	RFCTypeInternalConn   = 0x49 // INTERNAL_CONN
	RFCTypeLogicConn      = 0x4c // LOGIC_CONN
	RFCTypeCMCConn        = 0x4d // CMC_CONN
	RFCTypeSNACPICConn    = 0x53 // SNA_CPIC_CONN
	RFCTypeTCPConn        = 0x54 // TCP_CONN
	RFCTypeABAPDriverConn = 0x58 // ABAP_DRIVER_CONN
)

// Accept info flags (for version 3)
const (
	AcceptEInfo          = 0x01
	AcceptPing           = 0x02
	AcceptSNC            = 0x04
	AcceptConnEInfo      = 0x08
	AcceptCodePage       = 0x10
	AcceptNIPing         = 0x20
	AcceptExtInitOpt     = 0x40
	AcceptGWDistTrace    = 0x80
)

// Info2 flags (APPC layer)
const (
	Info2WithLongLUName = 0x01
	Info2GWImmediate    = 0x02
	Info2GWSNCActive    = 0x04
	Info2GWWaitLookUp   = 0x08
	Info2SNCInitPhase   = 0x10
	Info2GWStateless    = 0x20
)

// Info3 flags (APPC layer)
const (
	Info3GWWithCodePage        = 0x01
	Info3GWAsyncRFC            = 0x02
	Info3GWCancelHard          = 0x04
	Info3GWCancelSoft          = 0x08
	Info3GWWithGUITimeout      = 0x10
	Info3GWTermIOError         = 0x20
	Info3GWExtendedInitOptions = 0x40
	Info3GWDistTrace           = 0x80
)

// Info flags (APPC layer)
const (
	InfoSyncCPICFunction       = 0x0001
	InfoWithHostAddr           = 0x0002
	InfoWithGWSAPParamsHdr     = 0x0004
	InfoCPICSyncReq            = 0x0008
	InfoWithErrInfo            = 0x0010
	InfoDataWithTermOutput     = 0x0020
	InfoDataWithTermInput      = 0x0040
	InfoR3CPICLoginWithTerm    = 0x0080
)

// Vector flags (APPC layer)
const (
	VectorInitConversation = 0x01
	VectorAllocate         = 0x02
	VectorSendData         = 0x04
	VectorReceive          = 0x08
	VectorFlush            = 0x10
)

EnableExplicit

; ==================================================================================================
;  SNMP Library for PureBasic
;  Version : 1.0
;  Author  : Tatanas
;  Date    : 08/06/2026
; ==================================================================================================
;
;  Description
;  -----------
;  This module provides a complete SNMP client library for PureBasic applications, with support for
;  SNMPv1, SNMPv2c and SNMPv3. It includes high-level APIs for common network-management operations
;  such as GET, SET, WALK, GETBULK/BULKWALK and grouped multi-request execution, while also exposing
;  detailed result, type and error information for diagnostic and automation scenarios.
;
;  The library implements ASN.1/BER packet construction and decoding, UDP transport management,
;  request/response transaction handling, timeout and retry control, and MIB-aware value formatting.
;  It is designed to simplify the integration of SNMP monitoring, configuration and troubleshooting
;  features into PureBasic tools without requiring external SNMP command-line utilities.
;
;  Main Features
;  -------------
;  - SNMP protocol support: v1, v2c and v3.
;  - Request builders for GET, GETNEXT, GETBULK, WALK, BULKWALK and SET operations.
;  - Multi-request engine for batching heterogeneous SNMP operations across sessions.
;  - SNMPv3 USM support with noAuthNoPriv, authNoPriv and authPriv security levels.
;  - Authentication protocols: MD5, SHA-1, SHA-256, SHA-384 and SHA-512.
;  - Privacy protocols: DES, AES-128, AES-192 and AES-256 through OpenSSL/libcrypto.
;  - ASN.1/BER encoder and safe decoder for SNMP messages, PDUs and VarBind lists.
;  - MIB subsystem for loading MIB files, resolving symbolic names/OIDs and applying textual
;    conventions such as DisplayString, PhysAddress, TruthValue and TimeTicks.
;  - Structured error reporting for SNMP status codes, REPORT PDUs, transport errors,
;    security failures and decode errors.
;  - Callback-based result iteration and map-based result access for automation workflows.
;
;  Dependencies
;  ------------
;  SNMPv3 authentication and privacy features require OpenSSL/libcrypto. The library can use the
;  default libcrypto name or a custom path configured with SNMP_OpenSSL_SetLibraryPath() before the
;  first SNMPv3 session is created.
;
;  Notes
;  -----
;  This implementation focuses on client-side SNMP communication over UDP. It includes defensive
;  bounds checking, explicit resource cleanup and diagnostic debug output to help troubleshoot
;  malformed packets, unsupported devices, MIB parsing issues and cryptographic configuration errors.
;
; ==================================================================================================


; Message (SEQUENCE)
; ¦
; +- version (INTEGER)
; ¦
; +- headerData (SEQUENCE)
; ¦   +- msgID
; ¦   +- msgMaxSize
; ¦   +- msgFlags
; ¦   +- msgSecurityModel
; ¦
; +- securityParameters (OCTET STRING)   <-- BLOB
; ¦   ¦
; ¦   +- USM (SEQUENCE)                  <-- contenu du BLOB
; ¦       +- engineID        (OCTET STRING)
; ¦       +- engineBoots     (INTEGER)
; ¦       +- engineTime      (INTEGER)
; ¦       +- UserName        (OCTET STRING)
; ¦       +- authParameters  (OCTET STRING, 12 octets)
; ¦       +- privParameters  (OCTET STRING)
; ¦            +- AES : longueur = 8
; ¦            +- DES : longueur = 0
; ¦
; +- msgData
;     +- encryptedPDU (OCTET STRING)     <-- CIPHER


;-=== Public SNMP module API ===
DeclareModule SNMP

	; SNMP protocol versions
	#SNMP_VERSION_1  = 0
	#SNMP_VERSION_2C = 1
	#SNMP_VERSION_3  = 3
	
	; SNMPv3 authentication protocols
	#SNMP_AUTH_NONE 	= 0
	#SNMP_AUTH_MD5  	= 1
	#SNMP_AUTH_SHA1 	= 2
	#SNMP_AUTH_SHA256 = 3
	#SNMP_AUTH_SHA384 = 4
	#SNMP_AUTH_SHA512 = 5
	
	; SNMPv3 privacy (encryption) protocols
	#SNMP_PRIV_NONE 	= 0
	#SNMP_PRIV_DES 	= 1
	#SNMP_PRIV_AES 	= 2
	#SNMP_PRIV_AES192 = 3
	#SNMP_PRIV_AES256 = 4
	
	; SNMPv3 security levels (USM)
	#SNMP_SEC_LEVEL_NOAUTH     = 1
	#SNMP_SEC_LEVEL_AUTHNOPRIV = 2
	#SNMP_SEC_LEVEL_AUTHPRIV   = 3
	
	; SNMP PDU types (context-specific)
	#PDU_GET       = $A0
	#PDU_GETNEXT   = $A1
	#PDU_RESPONSE  = $A2
	#PDU_SET       = $A3
	#PDU_GETBULK   = $A5

	; Internal pseudo-PDU values used by the public WALK API only.
	; They are never encoded directly; WALK => GETNEXT, BULKWALK => GETBULK.
	#PDU_WALK		= 100
	#PDU_BULKWALK	= 101

	; Public SNMP value types used by the high-level API.
	; These values describe the logical type of a value before it is mapped to ASN.1.
	; They are mainly used for SET requests and for exposing decoded result types.
	Enumeration SNMP_ValueType
		#SNMP_TYPE_INTEGER    ; Signed integer value.
		#SNMP_TYPE_STRING		 ; Text string encoded as ASN.1 OCTET STRING.
		#SNMP_TYPE_HEXSTRING	 ; Hexadecimal input converted to raw OCTET STRING bytes.
		#SNMP_TYPE_OID			 ; Object identifier value.
		#SNMP_TYPE_IPADDRESS	 ; IPv4 address encoded as SNMP IpAddress.
		#SNMP_TYPE_COUNTER32	 ; 32-bit counter value.
		#SNMP_TYPE_COUNTER64	 ; 64-bit counter value.
		#SNMP_TYPE_GAUGE32	 ; 32-bit gauge value.
		#SNMP_TYPE_TIMETICKS	 ; TimeTicks value in hundredths of seconds.
		#SNMP_TYPE_OPAQUE		 ; Opaque binary value.
		#SNMP_TYPE_NULL		 ; ASN.1 NULL value.
	EndEnumeration

	; Structure SNMP_CollectValue: stores one collected value and its ASN.1 type.
	Structure SNMP_CollectValue
		value.s 	 ; formatted or input value
		asnType.i ; ASN.1 type tag
	EndStructure

	; Structure SNMP_CollectResult: stores the result and errors for one grouped request.
	Structure SNMP_CollectResult
		requestIndex.i ; grouped request index
		session.i 		; session handle
		requestOID.s 	; requested OID
		pduType.i 		; PDU type
		success.i 		; success flag
		Map values.SNMP_CollectValue() ; decoded values
		lastErrorStatus.i 	; last error-status
		lastErrorIndex.i 		; last error-index
		lastErrorOID.s 		; OID in last error
		lastSecurityError.s 	; last security/transport error
		lastDecodeError.s 	; last decode error
		lastErrorString.s 	; readable error text
	EndStructure
	
	
	;-=== Public Procedures ===
	Declare.i Mib_Init()
	Declare.i Mib_Load(filename.s)
	Declare.i SNMP_OpenSSL_SetLibraryPath(path.s)

	Declare.s SNMP_ValueTypeString(asnType.i)
	Declare.s SNMP_ValueMibTypeString(oid.s, asnType.i)

	Prototype.s SNMP_GetResultCallback(oid.s, value.s, userData.i)

	Declare.i SNMP_Get_Create(session.i)
	Declare.i SNMP_Get_Add(getHandle.i, oid.s)
	Declare.i SNMP_Get_Execute(getHandle.i)
	Declare.i SNMP_Get_Clear(getHandle.i)
	Declare.i SNMP_Get_Free(getHandle.i)
	Declare.i SNMP_Get_SetPdu(getHandle.i, pduType.i, maxRepetitions.i = 0)
	Declare.i SNMP_Get_IterateResults(getHandle.i, callback.SNMP_GetResultCallback, userData.i = 0)
	Declare.s SNMP_Get_Value(getHandle.i, oid.s)
	Declare.i SNMP_Get_HasValue(getHandle.i, oid.s)
	Declare.i SNMP_Get_ResultCount(getHandle.i)
	Declare.i SNMP_Get_ValueType(getHandle.i, oid.s)
	Declare.s SNMP_Get_ValueTypeString(getHandle.i, oid.s)
	Declare.s SNMP_Get_ValueMibTypeString(getHandle.i, oid.s)
	Declare.i SNMP_Get_GetLastError(getHandle.i)
	Declare.s SNMP_Get_GetLastErrorString(getHandle.i)
	Declare.s SNMP_Get_GetLastErrorOID(getHandle.i)
	Declare.s SNMP_Get_GetLastSecurityError(getHandle.i)
	Declare.s SNMP_Get_GetLastDecodeError(getHandle.i)

	Declare.i SNMP_Walk_Create(session.i)
	Declare.i SNMP_Walk_SetBaseOID(walkHandle.i, baseOID.s)
	Declare.i SNMP_Walk_SetPdu(walkHandle.i, pduType.i, maxRepetitions.i = 0)
	Declare.i SNMP_Walk_Free(walkHandle.i)
	Declare.i SNMP_Walk_IterateResults(walkHandle.i, callback.SNMP_GetResultCallback, userData.i = 0)
	Declare.i SNMP_Walk_Execute(walkHandle.i)
	Declare.i SNMP_Walk_ExecuteCallback(walkHandle.i, callback.SNMP_GetResultCallback, userData.i = 0)
	Declare.i SNMP_Walk_Clear(walkHandle.i)
	Declare.s SNMP_Walk_GetValue(walkHandle.i, oid.s)
	Declare.i SNMP_Walk_HasValue(walkHandle.i, oid.s)
	Declare.i SNMP_Walk_GetResultCount(walkHandle.i)
	Declare.s SNMP_Walk_GetValueTypeString(walkHandle.i, oid.s)
	Declare.s SNMP_Walk_GetValueMibTypeString(walkHandle.i, oid.s)
	Declare.i SNMP_Walk_GetLastError(walkHandle.i)
	Declare.s SNMP_Walk_GetLastErrorString(walkHandle.i)
	Declare.s SNMP_Walk_GetLastErrorOID(walkHandle.i)
	Declare.s SNMP_Walk_GetLastSecurityError(walkHandle.i)
	Declare.s SNMP_Walk_GetLastDecodeError(walkHandle.i)

	Declare.s SNMP_Set_GetLastSecurityError(set.i)
	Declare.s SNMP_Set_GetLastErrorOID(set.i)
	Declare.s SNMP_Set_GetLastErrorString(set.i)
	Declare.i SNMP_Set_GetLastError(set.i)
	Declare.i SNMP_Set_Create(session.i)
	Declare.i SNMP_Set_Add(setHandle.i, oid.s, valueType.i, value.s)
	Declare.i SNMP_Set_AddAuto(setHandle.i, oid.s, value.s)
	Declare.i SNMP_Set_Execute(setHandle.i)
	Declare.i SNMP_Set_Clear(setHandle.i)
	Declare.i SNMP_Set_Free(setHandle.i)

	Declare.i SNMP_CreateV2Session(target.s, port.i = 161, community.s = "public")
	Declare.i SNMP_CreateV3Session(target.s, port.i, user.s, securityLevel.i, authProto.i, authPass.s, privProto.i, privPass.s)
	Declare.i SNMP_DestroySession(session.i)
	Declare.i SNMP_SetDefaultTimeout(session.i, timeoutMs.i)
	Declare.i SNMP_SetDefaultRetries(session.i, retries.i)

	Declare.i SNMP_MultiReq_Create()
	Declare.i SNMP_MultiReq_Free(mrHandle.i)
	Declare.i SNMP_MultiReq_AddRequest(mrHandle.i, session.i, PduType.i, oid.s, maxRepetitions.i = 0)
	Declare.i SNMP_MultiReq_AddSet(mrHandle.i, setHandle.i)
	Declare.i SNMP_MultiReq_Execute(mrHandle.i, Array results.SNMP_CollectResult(1), globalTimeOut.i = 10000)
EndDeclareModule


;-=== Internal SNMP module implementation ===
Module SNMP

	Declare.i SNMP_HexStringToRawBuffer(hex.s, *outLen.INTEGER)
	Declare.i SNMP_OpenUDPIfNeeded(*sess.SNMPSession)
	Declare.i SNMP_SendUDP(connectionID.i, *msg.ASN1Buffer)
	Declare.i SNMP_ReceiveUDP(connectionID.i, *buf, bufSize.i, timeoutMs.i = 2000)
	Declare.i SNMP_ParseVarBindList(*pdu, pduLen.i, *resp.SNMP_Response)
	Declare.i SNMP_Walk_ContextSetError(*ctx.SNMPWalkContext, *tx.SNMPTransaction)


	#SNMPV3_FLAG_AUTH			= $01
	#SNMPV3_FLAG_PRIV			= $02
	#SNMPV3_FLAG_REPORTABLE	= $04
	
	#ASN_INTEGER      = $02
	#ASN_OCTETSTRING  = $04
	#ASN_NULL         = $05
	#ASN_OID          = $06
	#ASN_SEQUENCE     = $30

	#ASN_IPADDRESS    = $40
	#ASN_COUNTER32    = $41
	#ASN_GAUGE32      = $42
	#ASN_TIMETICKS    = $43
	#ASN_OPAQUE       = $44
	#ASN_COUNTER64    = $46

	; Internal transaction states used by the asynchronous request lifecycle.
	; A transaction starts as PENDING, then becomes DONE, ERROR, or TIMEOUT.
	Enumeration 1
		#TX_PENDING  ; Request has been sent or scheduled and is waiting for a response.
		#TX_DONE		 ; Response was received, decoded, and accepted successfully.
		#TX_ERROR	 ; Transaction failed because of SNMP error, REPORT, decode, or security error.
		#TX_TIMEOUT	 ; No valid response was received after all retries were exhausted.
	EndEnumeration

	; Maximum UDP packet size handled by this library.
	; PureBasic UDP handling is limited here to avoid oversized or truncated packets.
	#SNMP_UDP_MAX_PACKET_SIZE = 2048
	
	; Conservative default limit for GETBULK/BULKWALK max-repetitions.
	; Higher values may produce responses larger than #SNMP_UDP_MAX_PACKET_SIZE.
	#SNMP_BULK_SAFE_REPETITIONS = 15


	; Structure SNMPSession: stores transport, version, USM, crypto, counters, and transaction state.
	Structure SNMPSession
		udpsocket.i ; UDP socket handle

		host.s 				 ; agent host or IP
		port.i 				 ; agent UDP port
		defaulttimeoutMs.i ; internal field
		defaultRetries.i 	 ; default retry count

		community.s ; v1/v2c community

		version.i 	; SNMP version
		nextMsgId.i ; next SNMPv3 msgID
		nextRequestId.i 		; next request-id
		nextDiscoveryReqId.i ; next discovery request-id
		discoveryTimeoutMs.i ; discovery timeout in ms

		securityName.s  ; USM username
		securityLevel.i ; USM security level
		authProtocol.i  ; auth protocol
		authPassword.s  ; auth password
		privProtocol.i  ; privacy protocol
		privPassword.s  ; privacy password


		authDigestLen.i ; full digest length
		authParamLen.i  ; truncated auth length
		authKeyLen.i 	 ; auth key length

		privKeyBaseLen.i 	 ; base privacy key length
		privCipherKeyLen.i ; cipher key length
		privIVLen.i 		 ; IV length

		engineID.s 		; authoritative engineID hex
		engineBoots.i  ; authoritative engineBoots
		engineTime.i 	; authoritative engineTime

		maxRepetitions.i ; GETBULK repetitions

		desSaltCounter.l ; DES salt counter

		Map transactionsByReqId.i() ; pending transaction map
	EndStructure

	; Structure SNMP_Value: stores one decoded VarBind value.
	Structure SNMP_Value
		oid.s 	 ; dotted OID
		asnType.a ; ASN.1 type tag
		value.s 	 ; formatted or input value
	EndStructure

	; Structure SNMP_Response: stores one decoded response PDU.
	Structure SNMP_Response
		errorStatus.i 	; SNMP error-status
		errorIndex.i 	; SNMP error-index
		Array values.SNMP_Value(0) ; decoded values
	EndStructure

	; Structure ASN1Buffer: owns a growable ASN.1 encoding buffer.
	Structure ASN1Buffer
		*data 		; owned memory pointer
		size.i 		; used byte count
		capacity.i 	; allocated byte count
	EndStructure

	; Structure USM_ParsedSecurityParameters: stores parsed USM offsets, lengths, and decoded values.
	Structure USM_ParsedSecurityParameters
		usmSequenceValueOffset.i ; USM sequence value offset
		usmSequenceLen.i 			 ; USM sequence length
		usmEnd.i 					 ; USM end offset
		engineIDOffset.i 			 ; engineID offset
		engineIDLen.i 				 ; engineID length
		engineID.s 					 ; authoritative engineID hex
		engineBoots.i 				 ; authoritative engineBoots
		engineTime.i 				 ; authoritative engineTime
		userNameOffset.i 			 ; userName offset
		userNameLen.i 				 ; userName length
		userName.s 					 ; decoded USM user
		authParametersOffset.i 	 ; authParameters offset
		authParametersLen.i 		 ; authParameters length
		privParametersOffset.i 	 ; privParameters offset
		privParametersLen.i 		 ; privParameters length
	EndStructure

	; Structure SNMP_GetItem: stores one requested GET OID.
	Structure SNMP_GetItem
		oid.s ; dotted OID
	EndStructure

	; Structure SNMP_GetResult: stores one decoded result value and type.
	Structure SNMP_GetResult
		value.s 	 ; formatted or input value
		asnType.i ; ASN.1 type tag
	EndStructure

	; Structure SNMP_GetBuilder: stores a synchronous GET request and its results.
	Structure SNMP_GetBuilder
		session.i 				; session handle
		List items.SNMP_GetItem() ; builder item list
		pduType.i 				; PDU type
		maxRepetitions.i 		; GETBULK repetitions
		lastErrorStatus.i 	; last error-status
		lastErrorIndex.i 		; last error-index
		lastErrorOID.s 		; OID in last error
		lastSecurityError.s 	; last security/transport error
		lastDecodeError.s 	; last decode error
		Map results.SNMP_GetResult() ; results by OID
	EndStructure

	; Structure SNMP_WalkBuilder: stores a synchronous WALK request, state, and results.
	Structure SNMP_WalkBuilder
		session.i 				; session handle
		baseOID.s 				; WALK root OID
		useBulk.i 				; GETBULK flag
		maxRepetitions.i 		; GETBULK repetitions
		finished.i 				; completion flag
		lastErrorStatus.i 	; last error-status
		lastErrorIndex.i 		; last error-index
		lastErrorOID.s 		; OID in last error
		lastSecurityError.s 	; last security/transport error
		lastDecodeError.s 	; last decode error
		Map results.SNMP_GetResult() ; results by OID
	EndStructure

	Enumeration SNMP_SetEncoding
		#SNMP_ENCODING_TEXT
		#SNMP_ENCODING_HEX
	EndEnumeration

	; Structure SNMP_SetItem: stores one SET OID/value/type item.
	Structure SNMP_SetItem
		oid.s 		; dotted OID
		asnType.i 	; ASN.1 type tag
		encoding.i 	; SET value encoding
		value.s 		; formatted or input value
	EndStructure

	; Structure SNMP_SetBuilder: stores a synchronous SET request and last error state.
	Structure SNMP_SetBuilder
		session.i 				; session handle
		List items.SNMP_SetItem() ; builder item list
		lastErrorStatus.i 	; last error-status
		lastErrorIndex.i 		; last error-index
		lastErrorOID.s 		; OID in last error
		lastSecurityError.s 	; last security/transport error
	EndStructure

	; Structure SNMP_CollectSink: collects results for internal MultiReq/WALK flows.
	Structure SNMP_CollectSink
		Map results.SNMP_CollectValue() ; results by OID
		lastErrorStatus.i 	; last error-status
		lastErrorIndex.i 		; last error-index
		lastErrorOID.s 		; OID in last error
		lastSecurityError.s 	; last security/transport error
		lastDecodeError.s 	; last decode error
	EndStructure

	; Internal collection types used by the MultiReq engine.
	; These values select which SNMP operation must be created and how its result is collected.
	Enumeration SNMP_CollectType
		#SNMP_COLLECT_GET       ; Single GET request.
		#SNMP_COLLECT_GETNEXT	; Single GETNEXT request.
		#SNMP_COLLECT_GETBULK	; Single GETBULK request.
		#SNMP_COLLECT_WALK		; Iterative WALK using repeated GETNEXT requests.
		#SNMP_COLLECT_BULKWALK	; Iterative BULKWALK using repeated GETBULK requests.
		#SNMP_COLLECT_SET			; SET request built from an SNMP_SetBuilder.
	EndEnumeration

	; Structure SNMP_CollectParams: describes one request stored in a MultiReq object.
	Structure SNMP_CollectParams
		session.i 				; session handle
		collectType.i 			; MultiReq request kind
		oid.s 					; dotted OID
		maxRepetitions.i 		; GETBULK repetitions
		*tx.SNMPTransaction 	; transaction pointer
		*setBuilder.SNMP_SetBuilder ; SET builder pointer
	EndStructure

	; Structure SNMP_MultiRequest: stores a list of grouped requests.
	Structure SNMP_MultiRequest
		List requests.SNMP_CollectParams() ; grouped request list
	EndStructure

	; Internal WALK result target types.
	; They tell the WALK engine where decoded values and errors must be stored.
	Enumeration ModeType
		#WALK_TARGET_BUILDER  ; Store results/errors in an SNMP_WalkBuilder.
		#WALK_TARGET_SINK		 ; Store results/errors in an SNMP_CollectSink used by MultiReq.
	EndEnumeration

	; Structure SNMPWalkContext: tracks an in-progress WALK chain.
	Structure SNMPWalkContext
		baseOID.s 			 ; WALK root OID
		currentOID.s 		 ; current WALK OID
		useBulk.i 			 ; GETBULK flag
		maxRepetitions.i 	 ; GETBULK repetitions
		finished.i 			 ; completion flag
		targetType.i 		 ; result target kind
		targetPtr.i 		 ; result target pointer
		onResult.i 			 ; result callback
		callbackUserData.i ; callback user data
	EndStructure

	; Structure SNMPTransaction: represents one in-flight SNMP request and response.
	Structure SNMPTransaction
		*sess.SNMPSession 		; owning session
		requestId.i 				; correlation request-id
		msgId.i 						; SNMPv3 msgID
		pduTag.a 					; PDU tag
		maxRepetitions.i 			; GETBULK repetitions
		state.i 						; transaction state
		retriesLeft.i 				; remaining retries
		retryCount.i 				; retry count
		sentAt.q 					; last send timestamp
		timeoutMs.i 				; transaction timeout
		nextSendAt.q 				; next send timestamp
		*requestMsg.ASN1Buffer 	; encoded request
		ownsRequestMsg.i 			; request ownership flag
		response.SNMP_Response 	; decoded response
		reportOID.s 				; SNMPv3 REPORT OID
		reportValue.s 				; REPORT value
		*userPtr 					; user context pointer
		decodeError.s 				; decode error text
	EndStructure

	; Global registry of active SNMP sessions.
	; SNMP_Poll() iterates this list to process incoming packets and transaction timeouts.
	Global NewList g_sessions()

	; Structure MIB_Node: represents one node in the loaded MIB tree.
	Structure MIB_Node
		name.s 					; symbolic name
		index.i 					; MIB subidentifier
		oid.s 					; dotted OID
		parentPtr.i 			; parent node pointer
		asnType.i 				; ASN.1 type tag
		access.s 				; MIB access value
		textualConvention.s 	; textual convention
		Map children.i() 		; child node map
	EndStructure

	Prototype.s MIB_TC_Formatter_Proto(*buf, len.i)

	; Structure MIB_TC_Formatter: maps a textual convention to a formatter callback.
	Structure MIB_TC_Formatter
		name.s ; symbolic name
		formatter.MIB_TC_Formatter_Proto ; formatter callback
	EndStructure

	Global g_MIB_Initialized.i = #False
	Global NewMap g_MIB_LoadedFiles.i()
	Global NewMap g_MIB_TextualConventions.MIB_TC_Formatter()
	Global NewMap g_MIB_NodesByName.i()		; name -> *MIB_Node
	Global NewMap g_MIB_NodesByOID.i() 		; oid  -> *MIB_Node
	Global NewMap g_MIB_PendingParent.s() 	; childName -> parentName	

	Global g_ASN1_LastLength.i ; Global helper for ASN.1 length decoding (used by ASN1_ReadLength / ASN1_LastLengthValue)
	
	;-=== OpenSSL global Variables ===
	Global g_OpenSSL_Initialized.i = #False
	Global g_OpenSSL_LibPath.s     = ""
	Global libcrypto
	Global HMAC
	Global SHA1
	Global SHA256
	Global SHA384
	Global SHA512
	Global MD5
	Global EVP_sha1
	Global EVP_sha256
	Global EVP_sha384
	Global EVP_sha512
	Global EVP_aes_128_cfb128
	Global EVP_aes_192_cfb128
	Global EVP_aes_256_cfb128
	Global EVP_md5
	Global EVP_des_cbc
	Global EVP_EncryptInit_ex
	Global EVP_EncryptUpdate
	Global EVP_EncryptFinal_ex
	Global EVP_DecryptInit_ex
	Global EVP_DecryptUpdate
	Global EVP_DecryptFinal_ex
	Global EVP_CIPHER_CTX_new
	Global EVP_CIPHER_CTX_free
	Global EVP_CIPHER_CTX_set_padding
	Global OSSL_PROVIDER_load
	Global OSSL_PROVIDER_available

	Global g_OpenSSL_LegacyLoaded = #False


	;-=== ASN.1 / BER encoding and decoding ===
	
	; ASN1_ReadTag: Reads one ASN.1 tag byte from a trusted buffer and advances the caller offset.
	; This legacy helper has no bounds checks; packet input should use ASN1_ReadTagSafe.
	; Inputs:
	; - *buf: pointer to the memory buffer being parsed or written.
	; - *offset.INTEGER: in/out offset advanced by the parser.
	; Outputs: updates *buf, *offset.INTEGER when used as output/in-out parameters.
	; Returns: ASN.1 tag byte as an unsigned value; the caller offset is advanced by 1.
	Procedure.a ASN1_ReadTag(*buf, *offset.INTEGER)
		Protected tag = PeekA(*buf + *offset\i)
		*offset\i + 1
		ProcedureReturn tag & $FF
	EndProcedure


	; ASN1_ReadLength: Reads a BER definite length from a trusted buffer and advances the caller offset.
	; The decoded length is also stored in g_ASN1_LastLength for legacy callers.
	; Inputs:
	; - *buf: pointer to the memory buffer being parsed or written.
	; - *offset.INTEGER: in/out offset advanced by the parser.
	; Outputs: updates *buf, *offset.INTEGER when used as output/in-out parameters.
	; Returns: decoded BER value length; g_ASN1_LastLength receives the same value.
	Procedure.i ASN1_ReadLength(*buf, *offset.INTEGER)

		Protected len = PeekA(*buf + *offset\i) & $FF
		*offset\i + 1

		If len < 128
			g_ASN1_LastLength = len
			ProcedureReturn len
		EndIf

		Protected numBytes = len & $7F
		len = 0

		Protected i
		; Process each item in sequence.
		For i = 0 To numBytes - 1
			len = (len << 8) | (PeekA(*buf + *offset\i) & $FF)
			*offset\i + 1
		Next

		g_ASN1_LastLength = len
		ProcedureReturn len
	EndProcedure


	; ASN1_ReadTagSafe: Reads one ASN.1 tag byte with pointer and bounds validation.
	; On success it stores the tag in *tag and advances *offset by one byte.
	; Inputs:
	; - *buf: pointer to the memory buffer being parsed or written.
	; - bufLen.i: number of valid bytes in *buf.
	; - *offset.INTEGER: in/out offset advanced by the parser.
	; - *tag.INTEGER: output tag value.
	; Outputs: updates *buf, *offset.INTEGER, *tag.INTEGER when used as output/in-out parameters.
	; Returns: #True when a tag was read into *tag; #False on null pointers or out-of-bounds offset.
	Procedure.i ASN1_ReadTagSafe(*buf, bufLen.i, *offset.INTEGER, *tag.INTEGER)

		; Validate required pointers, handles, and sizes before use.
		If *buf = 0 Or *offset = 0 Or *tag = 0
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf

		If *offset\i < 0 Or *offset\i + 1 > bufLen
			ProcedureReturn #False
		EndIf

		*tag\i = PeekA(*buf + *offset\i) & $FF
		*offset\i + 1

		; Return #True after successful completion.
		ProcedureReturn #True

	EndProcedure
	
	
	; ASN1_ReadLengthSafe: Decodes a BER short-form or long-form definite length with full range checks.
	; It rejects indefinite lengths, oversize length fields, and values that exceed bufLen.
	; Inputs:
	; - *buf: pointer to the memory buffer being parsed or written.
	; - bufLen.i: number of valid bytes in *buf.
	; - *offset.INTEGER: in/out offset advanced by the parser.
	; - *length.INTEGER: output length value.
	; Outputs: updates *buf, *offset.INTEGER, *length.INTEGER when used as output/in-out parameters.
	; Returns: #True when a valid definite length was decoded into *length; #False on malformed or truncated BER.
	Procedure.i ASN1_ReadLengthSafe(*buf, bufLen.i, *offset.INTEGER, *length.INTEGER)

		; Validate required pointers, handles, and sizes before use.
		If *buf = 0 Or *offset = 0 Or *length = 0
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf

		If *offset\i < 0 Or *offset\i + 1 > bufLen
			ProcedureReturn #False
		EndIf

		Protected first.i = PeekA(*buf + *offset\i) & $FF
		*offset\i + 1

		If first < 128

			*length\i = first

			If *offset\i + *length\i > bufLen
				ProcedureReturn #False
			EndIf

			g_ASN1_LastLength = *length\i
			; Return #True after successful completion.
			ProcedureReturn #True

		EndIf

		Protected numBytes.i = first & $7F

		If numBytes = 0
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf

		If numBytes > SizeOf(Integer)
			ProcedureReturn #False
		EndIf

		If *offset\i + numBytes > bufLen
			ProcedureReturn #False
		EndIf

		Protected len.i = 0
		Protected i

		; Process each item in sequence.
		For i = 0 To numBytes - 1
			len = (len << 8) | (PeekA(*buf + *offset\i) & $FF)
			*offset\i + 1
		Next

		If len < 0
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf

		If *offset\i + len > bufLen
			ProcedureReturn #False
		EndIf

		*length\i = len
		g_ASN1_LastLength = len

		; Return #True after successful completion.
		ProcedureReturn #True

	EndProcedure
	
	
	; ASN1_ReadIntegerSafe: Decodes an ASN.1 INTEGER after its tag has already been consumed.
	; It reads the length, converts big-endian bytes, writes *value, and advances *offset.
	; Inputs:
	; - *buf: pointer to the memory buffer being parsed or written.
	; - bufLen.i: number of valid bytes in *buf.
	; - *offset.INTEGER: in/out offset advanced by the parser.
	; - *value.INTEGER: output integer value.
	; Outputs: updates *buf, *offset.INTEGER, *value.INTEGER when used as output/in-out parameters.
	; Returns: #True when the INTEGER value was decoded into *value; #False on invalid length or bounds failure.
	Procedure.i ASN1_ReadIntegerSafe(*buf, bufLen.i, *offset.INTEGER, *value.INTEGER)

		; Validate required pointers, handles, and sizes before use.
		If *buf = 0 Or *offset = 0 Or *value = 0
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf

		Protected len.INTEGER

		If ASN1_ReadLengthSafe(*buf, bufLen, *offset, len) = #False
			ProcedureReturn #False
		EndIf

		; Reject invalid length or failed-operation states.
		If len\i <= 0 Or len\i > SizeOf(Integer)
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf

		If *offset\i + len\i > bufLen
			ProcedureReturn #False
		EndIf

		Protected v.i = 0
		Protected i

		; Process each item in sequence.
		For i = 0 To len\i - 1
			v = (v << 8) | (PeekA(*buf + *offset\i + i) & $FF)
		Next

		*offset\i + len\i
		*value\i = v

		; Return #True after successful completion.
		ProcedureReturn #True

	EndProcedure
	
	
	; ASN1_ExpectTagSafe: Reads the next ASN.1 tag and verifies that it equals expectedTag.
	; It makes mandatory TLV boundaries explicit and stops parsing on malformed packets.
	; Inputs:
	; - *buf: pointer to the memory buffer being parsed or written.
	; - bufLen.i: number of valid bytes in *buf.
	; - *offset.INTEGER: in/out offset advanced by the parser.
	; - expectedTag.i: ASN.1 tag expected at the current offset.
	; Outputs: updates *buf, *offset.INTEGER when used as output/in-out parameters.
	; Returns: #True when the next tag equals expectedTag; #False when reading fails or the tag differs.
	Procedure.i ASN1_ExpectTagSafe(*buf, bufLen.i, *offset.INTEGER, expectedTag.i)
		Protected tag.INTEGER

		If ASN1_ReadTagSafe(*buf, bufLen, *offset, tag) = #False
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf
		If tag\i <> expectedTag
			ProcedureReturn #False
		EndIf

		; Return #True after successful completion.
		ProcedureReturn #True
	EndProcedure
	
	
	; ASN1_SkipValueSafe: Skips a value payload of a known length after validating the target range.
	; It expects the caller to have already decoded the tag and length.
	; Inputs:
	; - *buf: pointer to the memory buffer being parsed or written.
	; - bufLen.i: number of valid bytes in *buf.
	; - *offset.INTEGER: in/out offset advanced by the parser.
	; - length.i: number of bytes to encode or skip.
	; Outputs: updates *buf, *offset.INTEGER when used as output/in-out parameters.
	; Returns: #True when *offset was advanced by length; #False when the target range is invalid.
	Procedure.i ASN1_SkipValueSafe(*buf, bufLen.i, *offset.INTEGER, length.i)
		; Validate required pointers, handles, and sizes before use.
		If *buf = 0 Or *offset = 0
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf
		If length < 0 Or *offset\i < 0 Or *offset\i + length > bufLen
			ProcedureReturn #False
		EndIf
		*offset\i + length

		; Return #True after successful completion.
		ProcedureReturn #True
	EndProcedure
	
	
	; ASN1_SkipTLVSafe: Skips one complete ASN.1 TLV and optionally verifies its tag.
	; It safely reads tag and length, then skips the value bytes.
	; Inputs:
	; - *buf: pointer to the memory buffer being parsed or written.
	; - bufLen.i: number of valid bytes in *buf.
	; - *offset.INTEGER: in/out offset advanced by the parser.
	; - expectedTag.i: ASN.1 tag expected at the current offset.
	; Outputs: updates *buf, *offset.INTEGER when used as output/in-out parameters.
	; Returns: #True when the TLV was skipped successfully; #False on tag mismatch, malformed length, or bounds error.
	Procedure.i ASN1_SkipTLVSafe(*buf, bufLen.i, *offset.INTEGER, expectedTag.i = -1)
		Protected tag.INTEGER, length.INTEGER

		If ASN1_ReadTagSafe(*buf, bufLen, *offset, tag) = #False 		: ProcedureReturn #False : EndIf
		If expectedTag >= 0 And tag\i <> expectedTag 						: ProcedureReturn #False : EndIf
		If ASN1_ReadLengthSafe(*buf, bufLen, *offset, length) = #False : ProcedureReturn #False : EndIf

		ProcedureReturn ASN1_SkipValueSafe(*buf, bufLen, *offset, length\i)
	EndProcedure
	
	
	; ASN1_ReadOctetStringMetaSafe: Reads an OCTET STRING TLV and returns value offset and length without copying.
	; USM parsing uses this to reference engineID, userName, authParameters, and privParameters in-place.
	; Inputs:
	; - *buf: pointer to the memory buffer being parsed or written.
	; - bufLen.i: number of valid bytes in *buf.
	; - *offset.INTEGER: in/out offset advanced by the parser.
	; - *valueOffset.INTEGER: output offset of the value bytes.
	; - *valueLen.INTEGER: output length of the value bytes.
	; Outputs: updates *buf, *offset.INTEGER, *valueOffset.INTEGER, *valueLen.INTEGER when used as output/in-out parameters.
	; Returns: #True when OCTET STRING metadata was returned; #False when the TLV is not a valid OCTET STRING.
	Procedure.i ASN1_ReadOctetStringMetaSafe(*buf, bufLen.i, *offset.INTEGER, *valueOffset.INTEGER, *valueLen.INTEGER)

		Protected tag.INTEGER, length.INTEGER

		; Validate required pointers, handles, and sizes before use.
		If *buf = 0 Or *offset = 0 Or *valueOffset = 0 Or *valueLen = 0 								: ProcedureReturn #False : EndIf

		If ASN1_ReadTagSafe(*buf, bufLen, *offset, tag) = #False Or tag\i <> #ASN_OCTETSTRING 	: ProcedureReturn #False : EndIf
		If ASN1_ReadLengthSafe(*buf, bufLen, *offset, length) = #False 								: ProcedureReturn #False : EndIf

		If length\i < 0 Or *offset\i + length\i > bufLen 													: ProcedureReturn #False : EndIf

		*valueOffset\i = *offset\i
		*valueLen\i    = length\i

		*offset\i + length\i

		; Return #True after successful completion.
		ProcedureReturn #True

	EndProcedure
	
	
	; ASN1_ReadIntegerTLVSafe: Reads a complete ASN.1 INTEGER TLV in one call.
	; It verifies the INTEGER tag, decodes the value, and leaves *offset after the value.
	; Inputs:
	; - *buf: pointer to the memory buffer being parsed or written.
	; - bufLen.i: number of valid bytes in *buf.
	; - *offset.INTEGER: in/out offset advanced by the parser.
	; - *value.INTEGER: output integer value.
	; Outputs: updates *buf, *offset.INTEGER, *value.INTEGER when used as output/in-out parameters.
	; Returns: #True when a complete INTEGER TLV was decoded; #False when tag, length, or value parsing fails.
	Procedure.i ASN1_ReadIntegerTLVSafe(*buf, bufLen.i, *offset.INTEGER, *value.INTEGER)

		If ASN1_ExpectTagSafe(*buf, bufLen, *offset, #ASN_INTEGER) = #False 	: ProcedureReturn #False : EndIf
		If ASN1_ReadIntegerSafe(*buf, bufLen, *offset, *value) = #False 		: ProcedureReturn #False : EndIf

		; Return #True after successful completion.
		ProcedureReturn #True

	EndProcedure


	;-=== SNMPv3 USM parsing and discovery ===
	
	; USM_OpenSecurityParametersSafe: Opens the SNMPv3 securityParameters OCTET STRING and inner USM SEQUENCE.
	; On success *offset points to the first USM field and *usmEnd to the end of the USM sequence.
	; Inputs:
	; - *msg: pointer to an encoded SNMP message.
	; - msgLen.i: number of valid bytes in *msg.
	; - *offset.INTEGER: in/out offset advanced by the parser.
	; - *usmEnd.INTEGER: output offset immediately after the USM sequence.
	; Outputs: updates *msg, *offset.INTEGER, *usmEnd.INTEGER when used as output/in-out parameters.
	; Returns: #True when the inner USM SEQUENCE is opened; #False when the SNMPv3 wrapper is malformed.
	Procedure.i USM_OpenSecurityParametersSafe(*msg, msgLen.i, *offset.INTEGER, *usmEnd.INTEGER)

		Protected length.INTEGER, value.INTEGER
		Protected securityEnd.i, usmSeqEnd.i

		; Validate required pointers, handles, and sizes before use.
		If *msg = 0 Or msgLen <= 0 Or *offset = 0 Or *usmEnd = 0 : ProcedureReturn #False : EndIf

		*offset\i = 0

		If ASN1_ExpectTagSafe(*msg, msgLen, *offset, #ASN_SEQUENCE) = #False : ProcedureReturn #False : EndIf
		If ASN1_ReadLengthSafe(*msg, msgLen, *offset, length) = #False 		: ProcedureReturn #False : EndIf
		If ASN1_ReadIntegerTLVSafe(*msg, msgLen, *offset, value) = #False 	: ProcedureReturn #False : EndIf
		If ASN1_SkipTLVSafe(*msg, msgLen, *offset, #ASN_SEQUENCE) = #False 	: ProcedureReturn #False : EndIf
		If ASN1_ExpectTagSafe(*msg, msgLen, *offset, #ASN_OCTETSTRING) = #False : ProcedureReturn #False : EndIf
		If ASN1_ReadLengthSafe(*msg, msgLen, *offset, length) = #False 			: ProcedureReturn #False : EndIf

		securityEnd = *offset\i + length\i
		If securityEnd > msgLen : ProcedureReturn #False : EndIf

		If ASN1_ExpectTagSafe(*msg, securityEnd, *offset, #ASN_SEQUENCE) = #False 	: ProcedureReturn #False : EndIf
		If ASN1_ReadLengthSafe(*msg, securityEnd, *offset, length) = #False 			: ProcedureReturn #False : EndIf

		usmSeqEnd = *offset\i + length\i
		If usmSeqEnd > securityEnd : ProcedureReturn #False : EndIf

		*usmEnd\i = usmSeqEnd

		; Return #True after successful completion.
		ProcedureReturn #True

	EndProcedure


	;-=== ASN.1 / BER encoding and decoding ===
	
	; ASN1_LastLengthValue: Returns the last BER length decoded by the legacy length reader.
	; Used when older parsing helpers need the value length after a separate tag read.
	; Inputs: none.
	; Outputs: no output parameter.
	; Returns: last BER length decoded by ASN1_ReadLength or ASN1_ReadLengthSafe.
	Procedure.i ASN1_LastLengthValue()
		ProcedureReturn g_ASN1_LastLength
	EndProcedure
	
	
	; ASN1_ReadInteger: Decodes a trusted ASN.1 INTEGER after its tag has already been consumed.
	; It uses ASN1_ReadLength and accumulates the big-endian value bytes.
	; Inputs:
	; - *buf: pointer to the memory buffer being parsed or written.
	; - *offset.INTEGER: in/out offset advanced by the parser.
	; Outputs: updates *buf, *offset.INTEGER when used as output/in-out parameters.
	; Returns: decoded integer value read from the trusted ASN.1 INTEGER payload.
	Procedure.q ASN1_ReadInteger(*buf, *offset.INTEGER)

		Protected len = ASN1_ReadLength(*buf, *offset)
		Protected value.q = 0
		Protected i

		; Process each item in sequence.
		For i = 0 To len - 1
			value = (value << 8) | (PeekA(*buf + *offset\i + i) & $FF)
		Next

		*offset\i + len
		ProcedureReturn value
	EndProcedure
	
	
	; ASN1_ReadUnsigned: Converts raw big-endian bytes to an unsigned integer.
	; Used for INTEGER-like SNMP application types such as Counter, Gauge, and TimeTicks.
	; Inputs:
	; - *buf: pointer to the memory buffer being parsed or written.
	; - len.i: input value.
	; Outputs: updates *buf when used as output/in-out parameters.
	; Returns: decoded unsigned integer assembled from len big-endian bytes.
	Procedure.q ASN1_ReadUnsigned(*buf, len.i)
		Protected v.q = 0
		Protected i

		; Process each item in sequence.
		For i = 0 To len - 1
			v = (v << 8) | (PeekA(*buf + i) & $FF)
		Next

		ProcedureReturn v
	EndProcedure
	
	
	; ASN1_ReadIPv4: Formats an SNMP IpAddress value as dotted IPv4 text.
	; It requires exactly four bytes and returns an invalid marker otherwise.
	; Inputs:
	; - *buf: pointer to the memory buffer being parsed or written.
	; - len.i: input value.
	; Outputs: updates *buf when used as output/in-out parameters.
	; Returns: dotted IPv4 string, or "<invalid IPv4>" when len is not 4.
	Procedure.s ASN1_ReadIPv4(*buf, len.i)

		If len <> 4
			ProcedureReturn "<invalid IPv4>"
		EndIf

		ProcedureReturn Str(PeekA(*buf + 0) & $FF) + "." + Str(PeekA(*buf + 1) & $FF) + "." + Str(PeekA(*buf + 2) & $FF) + "." + Str(PeekA(*buf + 3) & $FF)
	EndProcedure
	
	
	; ASN1_ReadOpaqueHex: Formats an ASN.1 Opaque value as hexadecimal text prefixed with 0x.
	; This preserves unsupported binary values without interpreting their content.
	; Inputs:
	; - *buf: pointer to the memory buffer being parsed or written.
	; - len.i: input value.
	; Outputs: updates *buf when used as output/in-out parameters.
	; Returns: hexadecimal string prefixed with 0x representing the opaque bytes.
	Procedure.s ASN1_ReadOpaqueHex(*buf, len.i)

		Protected result.s = ""
		Protected i

		; Process each item in sequence.
		For i = 0 To len - 1
			result + RSet(Hex(PeekA(*buf + i) & $FF), 2, "0")
		Next

		ProcedureReturn "0x" + result
	EndProcedure
	
	
	; ASN1_NewBuffer: Allocates a growable ASN.1 output buffer.
	; The returned ASN1Buffer owns its data memory and must be released with ASN1_FreeBuffer.
	; Inputs:
	; - initialSize: input value.
	; Outputs: no output parameter.
	; Returns: pointer to a newly allocated ASN1Buffer; 0 only if allocation fails unexpectedly.
	Procedure.i ASN1_NewBuffer(initialSize = 32)

		; Allocate temporary memory owned by this procedure.
		Protected *buf.ASN1Buffer = AllocateMemory(SizeOf(ASN1Buffer))
		*buf\size = 0
		*buf\capacity = initialSize
		*buf\data = AllocateMemory(initialSize)

		ProcedureReturn *buf
	EndProcedure
	
	
	; ASN1_FreeBuffer: Frees an ASN1Buffer and its owned data memory.
	; A null pointer is accepted so cleanup paths can call it safely.
	; Inputs:
	; - *buf.ASN1Buffer: pointer to the memory buffer being parsed or written.
	; Outputs: updates *buf.ASN1Buffer when used as output/in-out parameters.
	; Returns: no explicit return value; releases the buffer when the pointer is non-null.
	Procedure ASN1_FreeBuffer(*buf.ASN1Buffer)

		If *buf = 0
			ProcedureReturn
		EndIf

		If *buf\data
			; Release temporary memory on this path.
			FreeMemory(*buf\data)
		EndIf

		FreeMemory(*buf)
	EndProcedure
	
	
	; ASN1_EnsureCapacity: Expands an ASN1Buffer until it can hold the requested byte count.
	; It doubles capacity with ReAllocateMemory while preserving already encoded bytes.
	; Inputs:
	; - *buf.ASN1Buffer: pointer to the memory buffer being parsed or written.
	; - needed.i: input value.
	; Outputs: updates *buf.ASN1Buffer when used as output/in-out parameters.
	; Returns: no explicit return value; *buf is expanded in place when needed.
	Procedure ASN1_EnsureCapacity(*buf.ASN1Buffer, needed.i)

		If needed > *buf\capacity
			; Continue until the parser or state reaches its stop condition.
			While needed > *buf\capacity
				*buf\capacity * 2
			Wend
			; Allocate temporary memory owned by this procedure.
			*buf\data = ReAllocateMemory(*buf\data, *buf\capacity)
		EndIf
	EndProcedure
	
	
	; ASN1_PutByte: Appends one byte to an ASN1Buffer.
	; The buffer is expanded first when the current capacity is not sufficient.
	; Inputs:
	; - *buf.ASN1Buffer: pointer to the memory buffer being parsed or written.
	; - value.a: input value.
	; Outputs: updates *buf.ASN1Buffer when used as output/in-out parameters.
	; Returns: no explicit return value; one byte is appended to *buf.
	Procedure ASN1_PutByte(*buf.ASN1Buffer, value.a)

		ASN1_EnsureCapacity(*buf, *buf\size + 1)
		PokeA(*buf\data + *buf\size, value)
		*buf\size + 1
	EndProcedure
	
	
	; ASN1_PutBytes: Appends a raw memory block to an ASN1Buffer.
	; Null or empty input is ignored; valid data is copied and the used size is updated.
	; Inputs:
	; - *buf.ASN1Buffer: pointer to the memory buffer being parsed or written.
	; - *src: pointer parameter.
	; - count.i: input value.
	; Outputs: updates *buf.ASN1Buffer, *src when used as output/in-out parameters.
	; Returns: no explicit return value; count bytes are appended when *src and count are valid.
	Procedure ASN1_PutBytes(*buf.ASN1Buffer, *src, count.i)

		; Validate required pointers, handles, and sizes before use.
		If *src = 0 Or count <= 0
			ProcedureReturn
		EndIf

		ASN1_EnsureCapacity(*buf, *buf\size + count)
		; Copy raw bytes between buffers.
		CopyMemory(*src, *buf\data + *buf\size, count)
		*buf\size + count
	EndProcedure
	
	
	; ASN1_PutLength: Encodes a BER definite length in short or long form.
	; Lengths below 128 use one byte; larger values are written big-endian after the long-form marker.
	; Inputs:
	; - *buf.ASN1Buffer: pointer to the memory buffer being parsed or written.
	; - length.i: number of bytes to encode or skip.
	; Outputs: updates *buf.ASN1Buffer when used as output/in-out parameters.
	; Returns: no explicit return value; the BER length bytes are appended to *buf.
	Procedure ASN1_PutLength(*buf.ASN1Buffer, length.i)

		If length < 128
			ASN1_PutByte(*buf, length)
			ProcedureReturn
		EndIf

		Protected tmp = length
		Protected numBytes = 0
		Protected i

		; Continue until the parser or state reaches its stop condition.
		While tmp > 0
			numBytes + 1
			tmp >> 8
		Wend

		ASN1_PutByte(*buf, $80 | numBytes)

		; Process each item in sequence.
		For i = numBytes - 1 To 0 Step -1
			ASN1_PutByte(*buf, (length >> (i * 8)) & $FF)
		Next
	EndProcedure
	
	
	; EncodeASN1_Integer: Builds a complete ASN.1 INTEGER TLV from a PureBasic integer.
	; It writes a minimal positive big-endian value and pads with zero when the sign bit would be set.
	; Inputs:
	; - value.i: input value.
	; Outputs: no output parameter.
	; Returns: ASN1Buffer pointer containing an INTEGER TLV; caller must free it with ASN1_FreeBuffer.
	Procedure.i EncodeASN1_Integer(value.i)

		Protected *valBuf.ASN1Buffer = ASN1_NewBuffer()
		Protected tmp.i = value
		Protected Dim bytes(8)
		Protected count = 0
		Protected i

		; Run the loop until the Until condition becomes true.
		Repeat
			bytes(count) = tmp & $FF
			tmp >> 8
			count + 1
		Until tmp = 0

		If bytes(count - 1) & $80
			ASN1_PutByte(*valBuf, 0)
		EndIf

		; Process each item in sequence.
		For i = count - 1 To 0 Step -1
			ASN1_PutByte(*valBuf, bytes(i))
		Next

		Protected *buf.ASN1Buffer = ASN1_NewBuffer()
		ASN1_PutByte(*buf, #ASN_INTEGER)
		ASN1_PutLength(*buf, *valBuf\size)
		ASN1_PutBytes(*buf, *valBuf\data, *valBuf\size)

		; Release an ASN.1 buffer after its bytes are no longer needed.
		ASN1_FreeBuffer(*valBuf)

		ProcedureReturn *buf
	EndProcedure
	
	
	; EncodeASN1_OctetString: Builds a complete ASN.1 OCTET STRING TLV from raw bytes.
	; A null pointer or zero length produces a valid empty OCTET STRING.
	; Inputs:
	; - *data: input raw data pointer.
	; - length.i: number of bytes to encode or skip.
	; Outputs: updates *data when used as output/in-out parameters.
	; Returns: ASN1Buffer pointer containing an OCTET STRING TLV; caller must free it with ASN1_FreeBuffer.
	Procedure.i EncodeASN1_OctetString(*data, length.i)

		Protected *buf.ASN1Buffer = ASN1_NewBuffer()

		ASN1_PutByte(*buf, #ASN_OCTETSTRING)
		ASN1_PutLength(*buf, length)

		If length > 0 And *data <> 0
			ASN1_PutBytes(*buf, *data, length)
		EndIf

		ProcedureReturn *buf
	EndProcedure
	
	
	; EncodeASN1_Null: Builds the ASN.1 NULL TLV used as GET-like VarBind placeholder values.
	; The encoded value length is always zero.
	; Inputs: none.
	; Outputs: no output parameter.
	; Returns: ASN1Buffer pointer containing a NULL TLV; caller must free it with ASN1_FreeBuffer.
	Procedure.i EncodeASN1_Null()

		Protected *buf.ASN1Buffer = ASN1_NewBuffer()
		ASN1_PutByte(*buf, #ASN_NULL)
		ASN1_PutByte(*buf, 0)
		ProcedureReturn *buf
	EndProcedure
	
	
	; EncodeASN1_Sequence: Wraps already encoded content in an ASN.1 SEQUENCE TLV.
	; The content bytes are copied; the input buffer remains owned by the caller.
	; Inputs:
	; - *contentBuf.ASN1Buffer: pointer parameter.
	; Outputs: updates *contentBuf.ASN1Buffer when used as output/in-out parameters.
	; Returns: ASN1Buffer pointer containing a SEQUENCE TLV wrapping the supplied content.
	Procedure.i EncodeASN1_Sequence(*contentBuf.ASN1Buffer)

		Protected *seq.ASN1Buffer = ASN1_NewBuffer()
		ASN1_PutByte(*seq, #ASN_SEQUENCE)
		ASN1_PutLength(*seq, *contentBuf\size)
		ASN1_PutBytes(*seq, *contentBuf\data, *contentBuf\size)

		ProcedureReturn *seq
	EndProcedure
	
	
	; EncodeASN1_ObjectIdentifier: Encodes a dotted OID string into an ASN.1 OBJECT IDENTIFIER TLV.
	; It combines the first two arcs and BER base-128 encodes the remaining subidentifiers.
	; Inputs:
	; - oid.s: dotted OID string.
	; Outputs: no output parameter.
	; Returns: ASN1Buffer pointer containing an OBJECT IDENTIFIER TLV, or 0 when the OID has fewer than two arcs.
	Procedure.i EncodeASN1_ObjectIdentifier(oid.s)

		Protected partsCount = CountString(oid, ".") + 1
		If partsCount < 2
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		Dim parts.s(partsCount - 1)
		Protected i

		; Process each item in sequence.
		For i = 0 To partsCount - 1
			parts(i) = StringField(oid, i + 1, ".")
		Next

		Protected *valBuf.ASN1Buffer = ASN1_NewBuffer()
		ASN1_PutByte(*valBuf, Val(parts(0)) * 40 + Val(parts(1)))

		Protected sub.q, tmp.q
		For i = 2 To partsCount - 1
			sub = Val(parts(i))
			If sub < 128
				ASN1_PutByte(*valBuf, sub)
			Else
				Dim temp(10)
				Protected cnt = 0
				; Continue until the parser or state reaches its stop condition.
				While sub > 0
					temp(cnt) = sub & $7F
					sub >> 7
					cnt + 1
				Wend
				While cnt > 1
					cnt - 1
					ASN1_PutByte(*valBuf, temp(cnt) | $80)
				Wend
				ASN1_PutByte(*valBuf, temp(0))
			EndIf
		Next

		Protected *buf.ASN1Buffer = ASN1_NewBuffer()
		ASN1_PutByte(*buf, #ASN_OID)
		ASN1_PutLength(*buf, *valBuf\size)
		ASN1_PutBytes(*buf, *valBuf\data, *valBuf\size)

		; Release an ASN.1 buffer after its bytes are no longer needed.
		ASN1_FreeBuffer(*valBuf)

		ProcedureReturn *buf
	EndProcedure
	
	
	; EncodeASN1_IpAddress: Encodes a dotted IPv4 string as an SNMP IpAddress TLV.
	; It validates four components, writes four bytes, and wraps them with #ASN_IPADDRESS.
	; Inputs:
	; - ip$: input value.
	; Outputs: no output parameter.
	; Returns: ASN1Buffer pointer containing an IpAddress TLV, or 0 when the IPv4 string is invalid or allocation fails.
	Procedure.i EncodeASN1_IpAddress(ip$)

		If CountString(ip$, ".") <> 3
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		; Allocate temporary memory owned by this procedure.
		Protected *raw = AllocateMemory(4)
		If *raw = 0
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		Protected i
		; Process each item in sequence.
		For i = 0 To 3
			PokeA(*raw + i, Val(StringField(ip$, i + 1, ".")) & $FF)
		Next

		Protected *buf.ASN1Buffer = ASN1_NewBuffer()
		ASN1_PutByte(*buf, #ASN_IPADDRESS)
		ASN1_PutLength(*buf, 4)
		ASN1_PutBytes(*buf, *raw, 4)

		; Release temporary memory on this path.
		FreeMemory(*raw)

		ProcedureReturn *buf
	EndProcedure

	; EncodeASN1_Unsigned32: Encodes a 32-bit unsigned SNMP application value with the supplied tag.
	; Used for Counter32, Gauge32, and TimeTicks SET values.
	; Inputs:
	; - value.q: input value.
	; - tag.a: input value.
	; Outputs: no output parameter.
	; Returns: ASN1Buffer pointer containing the requested 32-bit application TLV, or 0 on allocation failure.
	Procedure.i EncodeASN1_Unsigned32(value.q, tag.a)

		; Allocate temporary memory owned by this procedure.
		Protected *raw = AllocateMemory(4)
		If *raw = 0
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		PokeA(*raw + 0, (value >> 24) & $FF)
		PokeA(*raw + 1, (value >> 16) & $FF)
		PokeA(*raw + 2, (value >> 8)  & $FF)
		PokeA(*raw + 3,  value        & $FF)

		Protected *buf.ASN1Buffer = ASN1_NewBuffer()
		ASN1_PutByte(*buf, tag)
		ASN1_PutLength(*buf, 4)
		ASN1_PutBytes(*buf, *raw, 4)

		; Release temporary memory on this path.
		FreeMemory(*raw)

		ProcedureReturn *buf
	EndProcedure
	
	
	; EncodeASN1_Unsigned64: Encodes a Counter64 value as an SNMP application TLV.
	; It writes the minimal big-endian representation and pads when needed to avoid sign ambiguity.
	; Inputs:
	; - value.q: input value.
	; Outputs: no output parameter.
	; Returns: ASN1Buffer pointer containing a Counter64 TLV; caller must free it with ASN1_FreeBuffer.
	Procedure.i EncodeASN1_Unsigned64(value.q)

		Protected *valBuf.ASN1Buffer = ASN1_NewBuffer()
		Protected tmp.q = value
		Protected Dim bytes.a(7)
		Protected count = 0
		Protected i

		If tmp = 0
			bytes(0) = 0
			count = 1
		Else

			; Continue until the parser or state reaches its stop condition.
			While tmp > 0 And count < 8
				bytes(count) = tmp & $FF
				tmp >> 8
				count + 1
			Wend
		EndIf

		If bytes(count - 1) & $80
			ASN1_PutByte(*valBuf, 0)
		EndIf

		; Process each item in sequence.
		For i = count - 1 To 0 Step -1
			ASN1_PutByte(*valBuf, bytes(i))
		Next

		Protected *buf.ASN1Buffer = ASN1_NewBuffer()
		ASN1_PutByte(*buf, #ASN_COUNTER64)
		ASN1_PutLength(*buf, *valBuf\size)
		ASN1_PutBytes(*buf, *valBuf\data, *valBuf\size)

		; Release an ASN.1 buffer after its bytes are no longer needed.
		ASN1_FreeBuffer(*valBuf)
		ProcedureReturn *buf
	EndProcedure
	
	
	; EncodeASN1_VarBind: Builds one VarBind SEQUENCE from encoded OID and value TLVs.
	; The input TLVs are copied into the VarBind and remain owned by the caller.
	; Inputs:
	; - *oidBuf.ASN1Buffer: pointer parameter.
	; - *valueBuf.ASN1Buffer: pointer parameter.
	; Outputs: updates *oidBuf.ASN1Buffer, *valueBuf.ASN1Buffer when used as output/in-out parameters.
	; Returns: ASN1Buffer pointer containing one VarBind SEQUENCE; caller must free it with ASN1_FreeBuffer.
	Procedure.i EncodeASN1_VarBind(*oidBuf.ASN1Buffer, *valueBuf.ASN1Buffer)

		Protected *content.ASN1Buffer = ASN1_NewBuffer()
		ASN1_PutBytes(*content, *oidBuf\data,   *oidBuf\size)
		ASN1_PutBytes(*content, *valueBuf\data, *valueBuf\size)

		Protected *seq.ASN1Buffer = EncodeASN1_Sequence(*content)
		; Release an ASN.1 buffer after its bytes are no longer needed.
		ASN1_FreeBuffer(*content)

		ProcedureReturn *seq
	EndProcedure
	
	
	; EncodeASN1_VarBindList: Builds the VarBindList SEQUENCE from encoded VarBind buffers.
	; Each VarBind is appended in array order before the list is wrapped.
	; Inputs:
	; - Array varbinds.i(1): array of pre-encoded VarBind buffers.
	; Outputs: updates Array varbinds.i(1) when used as output/in-out parameters.
	; Returns: ASN1Buffer pointer containing the VarBindList SEQUENCE; caller must free it with ASN1_FreeBuffer.
	Procedure.i EncodeASN1_VarBindList(Array varbinds.i(1))

		Protected *content.ASN1Buffer = ASN1_NewBuffer()
		Protected i

		; Process each item in sequence.
		For i = 0 To ArraySize(varbinds())
			Protected *vb.ASN1Buffer = varbinds(i)
			ASN1_PutBytes(*content, *vb\data, *vb\size)
		Next

		Protected *seq.ASN1Buffer = EncodeASN1_Sequence(*content)
		; Release an ASN.1 buffer after its bytes are no longer needed.
		ASN1_FreeBuffer(*content)

		ProcedureReturn *seq
	EndProcedure
	
	
	; EncodeASN1_VarBind_FromSetItem: Encodes one SNMP_SetItem into a SET VarBind.
	; It converts the stored OID, value type, and text/hex encoding into ASN.1 TLVs.
	; Inputs:
	; - *item.SNMP_SetItem: pointer parameter.
	; Outputs: updates *item.SNMP_SetItem when used as output/in-out parameters.
	; Returns: ASN1Buffer pointer containing the SET VarBind, or 0 when the item cannot be encoded.
	Procedure.i EncodeASN1_VarBind_FromSetItem(*item.SNMP_SetItem)

		Protected *oidBuf.ASN1Buffer
		Protected *valBuf.ASN1Buffer

		*oidBuf = EncodeASN1_ObjectIdentifier(*item\oid)
		If *oidBuf = 0
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		; Choose the protocol or type-specific branch.
		Select *item\asnType

			Case #ASN_INTEGER
				*valBuf = EncodeASN1_Integer(Val(*item\value))

			Case #ASN_OCTETSTRING

				Select *item\encoding

					Case #SNMP_ENCODING_TEXT

						Protected byteLen = StringByteLength(*item\value, #PB_Ascii)
						; Allocate temporary memory owned by this procedure.
						Protected *buf = AllocateMemory(byteLen)

						If *buf = 0
							; Release an ASN.1 buffer after its bytes are no longer needed.
							ASN1_FreeBuffer(*oidBuf)
							; Return failure for the current path.
							ProcedureReturn 0
						EndIf

						PokeS(*buf, *item\value, byteLen, #PB_Ascii)
						*valBuf = EncodeASN1_OctetString(*buf, byteLen)
						; Release temporary memory on this path.
						FreeMemory(*buf)

					Case #SNMP_ENCODING_HEX

						Protected hexLen.i
						Protected *hexBuf = SNMP_HexStringToRawBuffer(*item\value, @hexLen)

						; Validate required pointers, handles, and sizes before use.
						If *hexBuf = 0 Or hexLen <= 0
							; Release an ASN.1 buffer after its bytes are no longer needed.
							ASN1_FreeBuffer(*oidBuf)
							; Return failure for the current path.
							ProcedureReturn 0
						EndIf

						*valBuf = EncodeASN1_OctetString(*hexBuf, hexLen)
						; Release temporary memory on this path.
						FreeMemory(*hexBuf)

					Default

						; Release an ASN.1 buffer after its bytes are no longer needed.
						ASN1_FreeBuffer(*oidBuf)
						; Return failure for the current path.
						ProcedureReturn 0

				EndSelect

			Case #ASN_OID
				*valBuf = EncodeASN1_ObjectIdentifier(*item\value)

			Case #ASN_IPADDRESS
				*valBuf = EncodeASN1_IpAddress(*item\value)

			Case #ASN_TIMETICKS
				*valBuf = EncodeASN1_Unsigned32(Val(*item\value), #ASN_TIMETICKS)

			Case #ASN_COUNTER32
				*valBuf = EncodeASN1_Unsigned32(Val(*item\value), #ASN_COUNTER32)

			Case #ASN_GAUGE32
				*valBuf = EncodeASN1_Unsigned32(Val(*item\value), #ASN_GAUGE32)

			Case #ASN_COUNTER64
				*valBuf = EncodeASN1_Unsigned64(Val(*item\value))

			Case #ASN_NULL
				*valBuf = EncodeASN1_Null()

			Default
				; Release an ASN.1 buffer after its bytes are no longer needed.
				ASN1_FreeBuffer(*oidBuf)
				; Return failure for the current path.
				ProcedureReturn 0
		EndSelect

		If *valBuf = 0
			; Release an ASN.1 buffer after its bytes are no longer needed.
			ASN1_FreeBuffer(*oidBuf)
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		Protected *vb.ASN1Buffer = EncodeASN1_VarBind(*oidBuf, *valBuf)

		; Release an ASN.1 buffer after its bytes are no longer needed.
		ASN1_FreeBuffer(*oidBuf)
		ASN1_FreeBuffer(*valBuf)

		ProcedureReturn *vb
	EndProcedure
	
	
	; EncodeASN1_ContextPDU: Wraps encoded PDU content with an SNMP context-specific PDU tag.
	; The content must already contain request-id, error or GETBULK fields, and VarBindList.
	; Inputs:
	; - tag.i: input value.
	; - *contentBuf.ASN1Buffer: pointer parameter.
	; Outputs: updates *contentBuf.ASN1Buffer when used as output/in-out parameters.
	; Returns: ASN1Buffer pointer containing the context-specific PDU TLV; caller must free it with ASN1_FreeBuffer.
	Procedure.i EncodeASN1_ContextPDU(tag.i, *contentBuf.ASN1Buffer)

		Protected *pdu.ASN1Buffer = ASN1_NewBuffer()
		Protected length = *contentBuf\size
		Protected i, tmp, numLenBytes

		ASN1_PutByte(*pdu, tag)

		If length < 128
			ASN1_PutByte(*pdu, length)
		Else
			tmp = length
			numLenBytes = 0

			; Continue until the parser or state reaches its stop condition.
			While tmp > 0
				numLenBytes + 1
				tmp >> 8
			Wend

			ASN1_PutByte(*pdu, $80 | numLenBytes)

			; Process each item in sequence.
			For i = numLenBytes - 1 To 0 Step -1
				ASN1_PutByte(*pdu, (length >> (8 * i)) & $FF)
			Next
		EndIf

		ASN1_PutBytes(*pdu, *contentBuf\data, *contentBuf\size)

		ProcedureReturn *pdu
	EndProcedure
	
	
	; DecodeOID: Decodes ASN.1 OBJECT IDENTIFIER value bytes to dotted OID text.
	; It expands the first combined arc and then decodes BER base-128 subidentifiers.
	; Inputs:
	; - *buf: pointer to the memory buffer being parsed or written.
	; - len.i: input value.
	; Outputs: updates *buf when used as output/in-out parameters.
	; Returns: dotted OID string, or an empty string when the input length is invalid.
	Procedure.s DecodeOID(*buf, len.i)

		; Reject invalid length or failed-operation states.
		If len <= 0
			ProcedureReturn ""
		EndIf

		Protected v = PeekA(*buf)
		Protected oid$ = Str(v / 40) + "." + Str(v % 40)
		Protected i, sub.q

		; Process each item in sequence.
		For i = 1 To len - 1
			sub = (sub << 7) | (PeekA(*buf + i) & $7F)
			If (PeekA(*buf + i) & $80) = 0
				oid$ + "." + Str(sub)
				sub = 0
			EndIf
		Next

		ProcedureReturn oid$
	EndProcedure
	
	
	;-=== SNMP helpers and public utilities ===
	
	; SNMP_HexStringToRawBuffer: Converts a user hex string to an allocated raw byte buffer for SET values.
	; It removes common separators, validates characters and even length, and returns the byte count in *outLen.
	; Inputs:
	; - hex.s: input value.
	; - *outLen.INTEGER: pointer parameter.
	; Outputs: updates *outLen.INTEGER when used as output/in-out parameters.
	; Returns: allocated raw byte buffer and *outLen set to its size; 0 and *outLen=0 on invalid hex or allocation failure.
	Procedure.i SNMP_HexStringToRawBuffer(hex.s, *outLen.INTEGER)

		Protected clean.s = UCase(hex)

		clean = ReplaceString(clean, ":", "")
		clean = ReplaceString(clean, " ", "")
		clean = ReplaceString(clean, "-", "")
		clean = ReplaceString(clean, #TAB$, "")
		clean = ReplaceString(clean, #CRLF$, "")
		clean = ReplaceString(clean, #LF$, "")

		If clean = ""
			*outLen\i = 0
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		If Len(clean) % 2 <> 0
			Debug "SNMP_HexStringToRawBuffer: odd hex length"
			*outLen\i = 0
			ProcedureReturn 0
		EndIf

		Protected i, c
		; Process each item in sequence.
		For i = 1 To Len(clean)
			c = Asc(Mid(clean, i, 1))
			If Not ((c >= '0' And c <= '9') Or (c >= 'A' And c <= 'F'))
				Debug "SNMP_HexStringToRawBuffer: invalid hex character"
				*outLen\i = 0
				; Return failure for the current path.
				ProcedureReturn 0
			EndIf
		Next

		Protected len = Len(clean) / 2
		; Allocate temporary memory owned by this procedure.
		Protected *buf = AllocateMemory(len)

		If *buf = 0
			*outLen\i = 0
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		; Process each item in sequence.
		For i = 0 To len - 1
			PokeA(*buf + i, Val("$" + Mid(clean, i * 2 + 1, 2)) & $FF)
		Next

		*outLen\i = len
		ProcedureReturn *buf
	EndProcedure


	;-=== Miscellaneous internals ===
	
	; ConvertStringToAsciiBin: Converts a PureBasic string to byte-per-character ASCII storage.
	; This avoids sending PureBasic Unicode memory when SNMP requires raw ASCII bytes.
	; Inputs:
	; - str$: input value.
	; Outputs: no output parameter.
	; Returns: ASCII byte string with one byte per source character.
	Procedure.s ConvertStringToAsciiBin(str$)

		Protected out$ = Space(Len(str$))
		Protected i

		; Process each item in sequence.
		For i = 0 To Len(str$) - 1
			PokeA(@out$ + i, Asc(Mid(str$, i + 1, 1)) & $FF)
		Next

		ProcedureReturn out$
	EndProcedure
	
	
	; HexStringToBinBuffer: Converts hexadecimal text to an allocated binary buffer.
	; It strips whitespace, pads odd-length input with a leading zero, and returns the byte length.
	; Inputs:
	; - hex$: input value.
	; - *outLen.INTEGER: pointer parameter.
	; Outputs: updates *outLen.INTEGER when used as output/in-out parameters.
	; Returns: allocated binary buffer and *outLen set to its size; 0 when the input string is empty or allocation fails.
	Procedure.i HexStringToBinBuffer(hex$, *outLen.INTEGER)
		If hex$ = ""
			Debug "HexStringToBinBuffer : hex$ string must not be empty"
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		Protected clean$ = ReplaceString(hex$, " ", "")
		clean$ = ReplaceString(clean$, #CRLF$, "")
		clean$ = ReplaceString(clean$, #LF$, "")
		clean$ = ReplaceString(clean$, #TAB$, "")


		If (Len(clean$) & 1) = 1
			clean$ = "0" + clean$
		EndIf

		Protected len = Len(clean$) / 2
		; Allocate temporary memory owned by this procedure.
		Protected *buf = AllocateMemory(len)
		Protected i

		; Process each item in sequence.
		For i = 0 To len - 1
			PokeA(*buf + i, Val("$" + Mid(clean$, i * 2 + 1, 2)))
		Next

		*outLen\i = len
		ProcedureReturn *buf
	EndProcedure
	
	
	;-=== MIB parsing, lookup, and formatting ===
	
	; MIB_AddStatic: adds a static node to the built-in MIB tree.
	; It updates or queries the loaded MIB tree, OID metadata, or textual-convention formatting state.
	; Inputs:
	; - name.s: input value.
	; - parent.s: input value.
	; - index.i: input value.
	; Outputs: no output parameter.
	; Returns: no meaningful return value; the static child node is registered in the global MIB maps.
	Procedure.i MIB_AddStatic(name.s, parent.s, index.i)
		Protected *p.MIB_Node = g_MIB_NodesByName(parent)
		; Allocate a new state object.
		Protected *n.MIB_Node = AllocateStructure(MIB_Node)

		*n\name   = name
		*n\index  = index
		*n\parentPtr = 0
		*n\oid    = *p\oid + "." + Str(index)
		NewMap *n\children()

		g_MIB_NodesByName(name) = *n
		g_MIB_NodesByOID(*n\oid) = *n
		*p\children(name) = *n
	EndProcedure
	
	
	; MIB_InitRoots: creates the built-in MIB root hierarchy.
	; It updates or queries the loaded MIB tree, OID metadata, or textual-convention formatting state.
	; Inputs: none.
	; Outputs: no output parameter.
	; Returns: no meaningful return value; root nodes are inserted into the global MIB maps.
	Procedure.i MIB_InitRoots()

		Protected *n.MIB_Node

		; Allocate a new state object.
		*n = AllocateStructure(MIB_Node)
		*n\name  = "iso"
		*n\index = 1
		*n\oid   = "1"
		NewMap *n\children()
		g_MIB_NodesByName("iso") = *n
		g_MIB_NodesByOID("1")    = *n

		MIB_AddStatic("org",       "iso",      3)
		MIB_AddStatic("dod",       "org",      6)
		MIB_AddStatic("internet",  "dod",      1)
		MIB_AddStatic("mgmt",      "internet", 2)
		MIB_AddStatic("mib-2",     "mgmt",     1)
		MIB_AddStatic("private",   "internet", 4)
		MIB_AddStatic("enterprises", "private", 1)
	EndProcedure
	
	
	; MIB_LinkParents: links parsed MIB nodes to their deferred parents.
	; It updates or queries the loaded MIB tree, OID metadata, or textual-convention formatting state.
	; Inputs: none.
	; Outputs: no output parameter.
	; Returns: no meaningful return value; pending parent links are resolved and the pending map is cleared.
	Procedure.i MIB_LinkParents()

		Protected *child.MIB_Node
		Protected *parent.MIB_Node
		Protected childName.s
		Protected parentName.s

		; Iterate over all elements in the collection.
		ForEach g_MIB_PendingParent()

			childName  = MapKey(g_MIB_PendingParent())
			parentName = g_MIB_PendingParent()

			If FindMapElement(g_MIB_NodesByName(), childName) = 0
				Continue
			EndIf
			*child = g_MIB_NodesByName()

			If FindMapElement(g_MIB_NodesByName(), parentName) = 0
				Continue
			EndIf
			*parent = g_MIB_NodesByName()

			*child\parentPtr = *parent

		Next

		; Reset the map contents.
		ClearMap(g_MIB_PendingParent())

	EndProcedure
	
	
	; MIB_RegisterObject: registers a parsed MIB object node.
	; It updates or queries the loaded MIB tree, OID metadata, or textual-convention formatting state.
	; Inputs:
	; - name.s: input value.
	; - index.i: input value.
	; - asnType.i: ASN.1 tag or value type.
	; - access.s: input value.
	; Outputs: no output parameter.
	; Returns: no meaningful return value; the object is added unless it is duplicate or ignored parser noise.
	Procedure.i MIB_RegisterObject(name.s, index.i, asnType.i, access.s)

		If FindMapElement(g_MIB_NodesByName(), name)
			ProcedureReturn
		EndIf

		If name = "OBJECT" Or name = "SYNTAX" Or name = "initiated"
			ProcedureReturn
		EndIf

		; Allocate a new state object.
		Protected *n.MIB_Node = AllocateStructure(MIB_Node)
		*n\name   = name
		*n\parentPtr = 0
		*n\index  = index
		*n\asnType = asnType
		*n\access  = access
		NewMap *n\children()

		g_MIB_NodesByName(name) = *n
	EndProcedure
	
	
	; MIB_ResolveTree: computes dotted OIDs for nodes whose parents are known.
	; It updates or queries the loaded MIB tree, OID metadata, or textual-convention formatting state.
	; Inputs: none.
	; Outputs: no output parameter.
	; Returns: no meaningful return value; resolvable nodes receive dotted OIDs and parent-child links.
	Procedure.i MIB_ResolveTree()

		Protected progress
		Protected *n.MIB_Node
		Protected *p.MIB_Node

		; Run the loop until the Until condition becomes true.
		Repeat
			progress = 0

			; Iterate over all elements in the collection.
			ForEach g_MIB_NodesByName()
				*n = g_MIB_NodesByName()

				If *n\oid <> ""
					Continue
				EndIf

				*p = *n\parentPtr
				; Validate required pointers, handles, and sizes before use.
				If *p = 0 Or *p\oid = ""
					Continue
				EndIf

				*n\oid = *p\oid + "." + Str(*n\index)
				*p\children(*n\name) = *n
				g_MIB_NodesByOID(*n\oid) = *n

				progress + 1
			Next

		Until progress = 0

	EndProcedure
	
	
	; MIB_NameToOID: returns the OID for a symbolic MIB name.
	; It updates or queries the loaded MIB tree, OID metadata, or textual-convention formatting state.
	; Inputs:
	; - name.s: input value.
	; Outputs: no output parameter.
	; Returns: dotted OID for the symbolic name, or an empty string when the name is unknown.
	Procedure.s MIB_NameToOID(name.s)
		If FindMapElement(g_MIB_NodesByName(), name)
			Protected *n.MIB_Node = g_MIB_NodesByName()
			ProcedureReturn *n\oid
		EndIf
		ProcedureReturn ""
	EndProcedure
	
	
	; MIB_OIDToName: returns the symbolic name for an exact OID.
	; It updates or queries the loaded MIB tree, OID metadata, or textual-convention formatting state.
	; Inputs:
	; - oid.s: dotted OID string.
	; Outputs: no output parameter.
	; Returns: symbolic name for the exact OID, or an empty string when the OID is unknown.
	Procedure.s MIB_OIDToName(oid.s)
		If FindMapElement(g_MIB_NodesByOID(), oid)
			Protected *n.MIB_Node = g_MIB_NodesByOID()
			ProcedureReturn *n\name
		EndIf
		ProcedureReturn ""
	EndProcedure
	
	
	; MIB_SyntaxToASN: maps MIB SYNTAX text to ASN.1 tags.
	; It updates or queries the loaded MIB tree, OID metadata, or textual-convention formatting state.
	; Inputs:
	; - syntax.s: input value.
	; Outputs: no output parameter.
	; Returns: ASN.1 tag matching the MIB syntax, or -1 when the syntax is unsupported.
	Procedure.i MIB_SyntaxToASN(syntax.s)

		syntax = LCase(syntax)

		; Choose the protocol or type-specific branch.
		Select syntax
			Case "integer", "integer32"
				ProcedureReturn #ASN_INTEGER

			Case "octet string", "displaystring", "physaddress"
				ProcedureReturn #ASN_OCTETSTRING

			Case "counter32"
				ProcedureReturn #ASN_COUNTER32

			Case "gauge32"
				ProcedureReturn #ASN_GAUGE32

			Case "timeticks"
				ProcedureReturn #ASN_TIMETICKS

			Case "counter64"
				ProcedureReturn #ASN_COUNTER64
		EndSelect

		ProcedureReturn -1
	EndProcedure
	
	
	; MIB_DumpNode: prints one MIB node and its children to Debug.
	; It updates or queries the loaded MIB tree, OID metadata, or textual-convention formatting state.
	; Inputs:
	; - *n.MIB_Node: pointer parameter.
	; - indent.i: input value.
	; Outputs: updates *n.MIB_Node when used as output/in-out parameters.
	; Returns: no meaningful return value; writes node information recursively to Debug output.
	Procedure.i MIB_DumpNode(*n.MIB_Node, indent.i = 0)

		If *n = 0
			ProcedureReturn
		EndIf

		Protected prefix.s = Space(indent * 2)
		Protected line.s

		line = prefix + *n\name + " (" + *n\oid + ")"

		If *n\access <> ""
			line + " [" + *n\access + "]"
		EndIf

		Debug line

		; Iterate over all elements in the collection.
		ForEach *n\children()
			Protected *child.MIB_Node = *n\children()
			MIB_DumpNode(*child, indent + 1)
		Next

	EndProcedure
	
	
	; MIB_CompareOID: compares two OIDs numerically for sorting.
	; It updates or queries the loaded MIB tree, OID metadata, or textual-convention formatting state.
	; Inputs:
	; - *a.String: pointer parameter.
	; - *b.String: pointer parameter.
	; Outputs: updates *a.String, *b.String when used as output/in-out parameters.
	; Returns: #PB_Sort_Lesser, #PB_Sort_Greater, or #PB_Sort_Equal for numeric OID ordering.
	Procedure.i MIB_CompareOID(*a.String, *b.String)
		Protected oid1.s = *a\s
		Protected oid2.s = *b\s

		Protected i, n1, n2, n, v1, v2

		n1 = CountString(oid1, ".") + 1
		n2 = CountString(oid2, ".") + 1

		If n1 < n2
			n = n1
		Else
			n = n2
		EndIf

		; Process each item in sequence.
		For i = 1 To n
			v1 = Val(StringField(oid1, i, "."))
			v2 = Val(StringField(oid2, i, "."))

			If v1 < v2
				ProcedureReturn #PB_Sort_Lesser
			ElseIf v1 > v2
				ProcedureReturn #PB_Sort_Greater
			EndIf
		Next

		If n1 < n2
			ProcedureReturn #PB_Sort_Lesser
		ElseIf n1 > n2
			ProcedureReturn #PB_Sort_Greater
		EndIf

		ProcedureReturn #PB_Sort_Equal
	EndProcedure
	
	
	; MIB_DumpTree: prints the resolved MIB tree to Debug.
	; It updates or queries the loaded MIB tree, OID metadata, or textual-convention formatting state.
	; Inputs: none.
	; Outputs: no output parameter.
	; Returns: no meaningful return value; writes the tree view to Debug output.
	Procedure.i MIB_DumpTree()

		Debug "===== MIB TREE DUMP ====="
		; Iterate over all elements in the collection.
		ForEach g_MIB_NodesByName()
			Protected *n.MIB_Node = g_MIB_NodesByName()

			If *n\parentPtr = 0 And *n\oid <> ""
				MIB_DumpNode(*n, 0)
			EndIf
		Next
		Debug "===== END OF MIB TREE ====="

	EndProcedure
	
	
	; MIB_DumpFlat: prints the OID map to Debug.
	; It updates or queries the loaded MIB tree, OID metadata, or textual-convention formatting state.
	; Inputs: none.
	; Outputs: no output parameter.
	; Returns: no meaningful return value; writes the unsorted OID map to Debug output.
	Procedure.i MIB_DumpFlat()

		Debug "===== MIB FLAT DUMP ====="
		; Iterate over all elements in the collection.
		ForEach g_MIB_NodesByOID()
			Protected *n.MIB_Node = g_MIB_NodesByOID()
			Debug *n\oid + " -> " + *n\name
		Next
		Debug "===== END OF MIB FLAT DUMP ====="

	EndProcedure
	
	
	; MIB_DumpFlatSorted: prints the OID map sorted numerically.
	; It updates or queries the loaded MIB tree, OID metadata, or textual-convention formatting state.
	; Inputs: none.
	; Outputs: no output parameter.
	; Returns: no meaningful return value; writes the numerically sorted OID map to Debug output.
	Procedure.i MIB_DumpFlatSorted()

		Protected count = MapSize(g_MIB_NodesByOID())
		If count = 0
			Debug "===== MIB FLAT DUMP (EMPTY) ====="
			ProcedureReturn
		EndIf

		Dim oids.String(count - 1)
		Protected i = 0

		; Iterate over all elements in the collection.
		ForEach g_MIB_NodesByOID()
			oids(i)\s = MapKey(g_MIB_NodesByOID())
			i + 1
		Next

		CustomSortArray(oids(), @MIB_CompareOID())

		Debug "===== MIB FLAT DUMP (SORTED) ====="
		; Process each item in sequence.
		For i = 0 To ArraySize(oids())
			If FindMapElement(g_MIB_NodesByOID(), oids(i)\s)
				Protected *n.MIB_Node = g_MIB_NodesByOID()
				Debug oids(i)\s + " -> " + *n\name
			EndIf
		Next
		Debug "===== END OF MIB FLAT DUMP ====="

	EndProcedure
	
	
	; MIB_DumpUnresolved: prints nodes whose OID could not be resolved.
	; It updates or queries the loaded MIB tree, OID metadata, or textual-convention formatting state.
	; Inputs: none.
	; Outputs: no output parameter.
	; Returns: no meaningful return value; writes unresolved nodes and their count to Debug output.
	Procedure.i MIB_DumpUnresolved()
		Protected i

		Debug "===== UNRESOLVED MIB NODES ====="

		; Iterate over all elements in the collection.
		ForEach g_MIB_NodesByName()
			Protected *n.MIB_Node = g_MIB_NodesByName()

			If *n\oid = ""
				Debug "UNRESOLVED: " + *n\name + " (index=" + Str(*n\index) + ")"
				i + 1
			EndIf
		Next

		Debug "===== END UNRESOLVED ====="
		Debug "===== " + i + " UNRESOLVED MIB NODES " + "====="

	EndProcedure
	
	
	; MIB_FindNodeByOID_Prefix: finds the closest known MIB node prefix for an OID.
	; It updates or queries the loaded MIB tree, OID metadata, or textual-convention formatting state.
	; Inputs:
	; - oid.s: dotted OID string.
	; Outputs: no output parameter.
	; Returns: pointer to the closest known MIB node prefix, or 0 when no prefix is known.
	Procedure.i MIB_FindNodeByOID_Prefix(oid.s)

		Protected testOID.s = oid

		; Continue until the parser or state reaches its stop condition.
		While CountString(testOID, ".") > 0

			If FindMapElement(g_MIB_NodesByOID(), testOID)
				ProcedureReturn g_MIB_NodesByOID()
			EndIf

			testOID = Left(testOID, Len(testOID) - Len(StringField(testOID, CountString(testOID, ".") + 1, ".")) - 1)
		Wend

		; Return failure for the current path.
		ProcedureReturn 0
	EndProcedure
	
	
	; MIB_KnowsOID: checks whether an OID belongs to a known MIB prefix.
	; It updates or queries the loaded MIB tree, OID metadata, or textual-convention formatting state.
	; Inputs:
	; - oid.s: dotted OID string.
	; Outputs: no output parameter.
	; Returns: #True when the OID or one of its prefixes is known; #False otherwise.
	Procedure.i MIB_KnowsOID(oid.s)
		ProcedureReturn Bool(MIB_FindNodeByOID_Prefix(oid) <> 0)
	EndProcedure
	
	
	; MIB_GetNodeByOID: returns the closest known MIB node for an OID.
	; It updates or queries the loaded MIB tree, OID metadata, or textual-convention formatting state.
	; Inputs:
	; - oid.s: dotted OID string.
	; Outputs: no output parameter.
	; Returns: pointer to the closest known MIB node prefix, or 0 when none exists.
	Procedure.i MIB_GetNodeByOID(oid.s)
		ProcedureReturn MIB_FindNodeByOID_Prefix(oid)
	EndProcedure
	
	
	; MIB_Format_PhysAddress: formats PhysAddress bytes as colon-separated hex.
	; It updates or queries the loaded MIB tree, OID metadata, or textual-convention formatting state.
	; Inputs:
	; - *buf: pointer to the memory buffer being parsed or written.
	; - len.i: input value.
	; Outputs: updates *buf when used as output/in-out parameters.
	; Returns: colon-separated hexadecimal string built from the supplied bytes.
	Procedure.s MIB_Format_PhysAddress(*buf, len.i)

		Protected i, b
		Protected out.s = ""

		; Process each item in sequence.
		For i = 0 To len - 1
			b = PeekA(*buf + i) & $FF
			out + RSet(Hex(b), 2, "0")
			If i < len - 1
				out + ":"
			EndIf
		Next

		ProcedureReturn out
	EndProcedure
	
	
	; MIB_Format_TruthValue: formats a TruthValue integer as true or false.
	; It updates or queries the loaded MIB tree, OID metadata, or textual-convention formatting state.
	; Inputs:
	; - *buf: pointer to the memory buffer being parsed or written.
	; - len.i: input value.
	; Outputs: updates *buf when used as output/in-out parameters.
	; Returns: "true" when the encoded integer equals 1; "false" otherwise.
	Procedure.s MIB_Format_TruthValue(*buf, len.i)

		; Reject invalid length or failed-operation states.
		If len <= 0
			ProcedureReturn "false"
		EndIf

		Protected v = ASN1_ReadUnsigned(*buf, len)

		If v = 1
			ProcedureReturn "true"
		EndIf

		ProcedureReturn "false"
	EndProcedure
	
	
	; MIB_Format_DisplayString: formats DisplayString bytes as UTF-8 text.
	; It updates or queries the loaded MIB tree, OID metadata, or textual-convention formatting state.
	; Inputs:
	; - *buf: pointer to the memory buffer being parsed or written.
	; - len.i: input value.
	; Outputs: updates *buf when used as output/in-out parameters.
	; Returns: UTF-8 decoded string from the supplied value bytes.
	Procedure.s MIB_Format_DisplayString(*buf, len.i)
		ProcedureReturn PeekS(*buf, len, #PB_UTF8)
	EndProcedure
	
	
	; MIB_Format_TimeTicks: formats TimeTicks bytes as uptime text.
	; It updates or queries the loaded MIB tree, OID metadata, or textual-convention formatting state.
	; Inputs:
	; - *buf: pointer to the memory buffer being parsed or written.
	; - len.i: input value.
	; Outputs: updates *buf when used as output/in-out parameters.
	; Returns: formatted uptime string with optional days and hh:mm:ss.cc.
	Procedure.s MIB_Format_TimeTicks(*buf, len.i)

		Protected ticks.q = ASN1_ReadUnsigned(*buf, len)

		Protected totalSeconds.q = ticks / 100
		Protected centi.i        = ticks % 100

		Protected days.q    = totalSeconds / 86400
		Protected hours.i   = (totalSeconds % 86400) / 3600
		Protected minutes.i = (totalSeconds % 3600) / 60
		Protected seconds.i = totalSeconds % 60

		Protected out.s = ""

		If days > 0
			out + Str(days) + "d "
		EndIf

		out + RSet(Str(hours),   2, "0") + ":"
		out + RSet(Str(minutes), 2, "0") + ":"
		out + RSet(Str(seconds), 2, "0")

		out + "." + RSet(Str(centi), 2, "0")

		ProcedureReturn out
	EndProcedure
	
	
	; MIB_IsTextualConvention: checks for supported textual conventions.
	; It updates or queries the loaded MIB tree, OID metadata, or textual-convention formatting state.
	; Inputs:
	; - syntax.s: input value.
	; Outputs: no output parameter.
	; Returns: #True for supported textual conventions; #False for other syntax names.
	Procedure.i MIB_IsTextualConvention(syntax.s)

		; Choose the protocol or type-specific branch.
		Select LCase(syntax)
			Case "displaystring"
				; Return #True after successful completion.
				ProcedureReturn #True
			Case "physaddress"
				ProcedureReturn #True
			Case "truthvalue"
				ProcedureReturn #True
			Case "timeticks"
				ProcedureReturn #True
		EndSelect

		; Return #False for failed validation.
		ProcedureReturn #False
	EndProcedure
	
	
	; MIB_RegisterTC: registers a textual-convention formatter.
	; It updates or queries the loaded MIB tree, OID metadata, or textual-convention formatting state.
	; Inputs:
	; - name.s: input value.
	; - formatter.i: input value.
	; Outputs: no output parameter.
	; Returns: no meaningful return value; the formatter is stored in g_MIB_TextualConventions.
	Procedure.i MIB_RegisterTC(name.s, formatter.i)

		Protected tc.MIB_TC_Formatter
		tc\name = name
		tc\formatter = formatter

		g_MIB_TextualConventions(name) = tc

	EndProcedure
	
	
	; MIB_InitTextualConventions: registers all built-in textual-convention formatters.
	; It updates or queries the loaded MIB tree, OID metadata, or textual-convention formatting state.
	; Inputs: none.
	; Outputs: no output parameter.
	; Returns: no meaningful return value; built-in textual-convention formatters are registered.
	Procedure.i MIB_InitTextualConventions()
		MIB_RegisterTC("PhysAddress", @MIB_Format_PhysAddress())
		MIB_RegisterTC("TruthValue",  @MIB_Format_TruthValue())
		MIB_RegisterTC("DisplayString", @MIB_Format_DisplayString())
		MIB_RegisterTC("TimeTicks",     @MIB_Format_TimeTicks())
	EndProcedure
	
	
	; MIB_LoadFile: Parses a MIB file and adds OBJECT IDENTIFIER and OBJECT-TYPE definitions to the MIB tree.
	; It extracts syntax, access, parent/index links, registers nodes, links parents, and resolves OIDs.
	; Inputs:
	; - filename.s: file path.
	; Outputs: no output parameter.
	; Returns: #True when the file was read and parsed; #False when the file cannot be opened.
	Procedure.i MIB_LoadFile(filename.s)

		Protected file = ReadFile(#PB_Any, filename)
		If file = 0
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf

		Protected line.s
		Protected defLine.s
		Protected tmp.s
		Protected inObject = #False
		Protected objName.s
		Protected syntax.s
		Protected access.s
		Protected parent.s
		Protected index.i

		; Continue until the parser or state reaches its stop condition.
		While Not Eof(file)

			line = Trim(ReadString(file))

			If line = "" Or Left(line, 2) = "--"
				Continue
			EndIf

			If FindString(line, "OBJECT IDENTIFIER", 1)

				Protected name$ = StringField(line, 1, " ")
				If name$ = "OBJECT" Or name$ = "SYNTAX"
					Continue
				EndIf

				defLine = line
				While Not FindString(defLine, "::=", 1) And Not Eof(file)
					defLine = Trim(ReadString(file))
				Wend

				If FindString(defLine, "{", 1)
					tmp = Trim(Mid(defLine, FindString(defLine, "{", 1) + 1))
					tmp = ReplaceString(tmp, "}", "")

					parent = StringField(tmp, 1, " ")
					index  = Val(StringField(tmp, 2, " "))

					MIB_RegisterObject(name$, index, -1, "")

					g_MIB_PendingParent(name$) = parent
				EndIf

				Continue
			EndIf

			If FindString(line, "OBJECT-TYPE", 1)
				objName = StringField(line, 1, " ")
				syntax  = ""
				access  = ""
				parent  = ""
				index   = -1
				inObject = #True
				Continue
			EndIf

			If inObject = #False
				Continue
			EndIf

			If FindString(line, "SYNTAX", 1)
				syntax = Trim(Mid(line, FindString(line, "SYNTAX", 1) + 6))
				syntax = StringField(syntax, 1, " ")
				Continue
			EndIf

			If FindString(line, "MAX-ACCESS", 1)
				access = Trim(Mid(line, FindString(line, "MAX-ACCESS", 1) + Len("MAX-ACCESS")))
				Continue
			ElseIf FindString(line, "ACCESS", 1)
				access = Trim(Mid(line, FindString(line, "ACCESS", 1) + Len("ACCESS")))
				Continue
			EndIf

			If FindString(line, "::=", 1)

				If FindString(line, "{", 1)
					tmp = Trim(Mid(line, FindString(line, "{", 1) + 1))
					tmp = ReplaceString(tmp, "}", "")

					parent = StringField(tmp, 1, " ")
					index  = Val(StringField(tmp, 2, " "))
				EndIf

				If parent <> "" And index >= 0
					Protected asn

					If MIB_IsTextualConvention(syntax)

						; Choose the protocol or type-specific branch.
						Select LCase(syntax)
							Case "displaystring", "physaddress"
								asn = #ASN_OCTETSTRING
							Case "truthvalue"
								asn = #ASN_INTEGER
							Case "timeticks"
								asn = #ASN_TIMETICKS
							Default
								asn = -1
						EndSelect

						; Reject invalid length or failed-operation states.
						If asn <= 0
							Debug "MIB_LoadFile: unsupported textual convention " + syntax + " for " + objName
							inObject = #False
							Continue
						EndIf

						MIB_RegisterObject(objName, index, asn, access)

						Protected *n.MIB_Node = g_MIB_NodesByName(objName)
						*n\textualConvention = syntax

					Else
						asn = MIB_SyntaxToASN(syntax)
						MIB_RegisterObject(objName, index, asn, access)
					EndIf


					g_MIB_PendingParent(objName) = parent

				EndIf

				inObject = #False
			EndIf

		Wend

		CloseFile(file)

		MIB_LinkParents()

		MIB_ResolveTree()

		; Return #True after successful completion.
		ProcedureReturn #True
	EndProcedure
	
	
	; Mib_Init: Initializes the MIB subsystem once with static roots and textual conventions.
	; It also attempts to load SNMPv2-MIB.mib and marks the MIB engine initialized.
	; Inputs: none.
	; Outputs: no output parameter.
	; Returns: #True when initialization is performed; #False when the MIB engine was already initialized.
	Procedure.i Mib_Init()

		If g_MIB_Initialized
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf

		MIB_InitRoots()
		MIB_InitTextualConventions()

		MIB_LoadFile("SNMPv2-MIB.mib")

		g_MIB_Initialized = #True

		Debug "SNMP_Mib_Init: MIB engine initialized"
		; Return #True after successful completion.
		ProcedureReturn #True
	EndProcedure
	
	
	; Mib_Load: Loads one additional MIB file into the initialized MIB database.
	; It rejects duplicate filenames, parses the file, records successful loads, and reports errors through Debug.
	; Inputs:
	; - filename.s: file path.
	; Outputs: no output parameter.
	; Returns: #True when the MIB file is newly loaded; #False when not initialized, duplicate, or load failed.
	Procedure.i Mib_Load(filename.s)

		If Not g_MIB_Initialized
			Debug "SNMP_Mib_Load: call SNMP_Mib_Init() first"
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf

		If FindMapElement(g_MIB_LoadedFiles(), filename)
			Debug "SNMP_Mib_Load: already loaded " + filename
			ProcedureReturn #False
		EndIf

		If MIB_LoadFile(filename)
			g_MIB_LoadedFiles(filename) = #True
			Debug "SNMP_Mib_Load: loaded " + filename
			; Return #True after successful completion.
			ProcedureReturn #True
		EndIf

		Debug "SNMP_Mib_Load: failed to load " + filename
		; Return #False for failed validation.
		ProcedureReturn #False
	EndProcedure


	;-=== SNMP helpers and public utilities ===
	
	; SNMP_ValueTypeToASN: Converts between internal ASN.1 tags, public SNMP value types, and readable type names.
	; It uses loaded MIB metadata when an OID is supplied and falls back to ASN.1 names otherwise.
	; Inputs:
	; - apiType.i: input value.
	; Outputs: no output parameter.
	; Returns: ASN.1 tag corresponding to the public value type, or -1 for an unknown public type.
	Procedure.i SNMP_ValueTypeToASN(apiType.i)

		; Choose the protocol or type-specific branch.
		Select apiType

			Case #SNMP_TYPE_INTEGER
				ProcedureReturn #ASN_INTEGER

			Case #SNMP_TYPE_STRING, #SNMP_TYPE_HEXSTRING
				ProcedureReturn #ASN_OCTETSTRING

			Case #SNMP_TYPE_OID
				ProcedureReturn #ASN_OID

			Case #SNMP_TYPE_IPADDRESS
				ProcedureReturn #ASN_IPADDRESS

			Case #SNMP_TYPE_COUNTER32
				ProcedureReturn #ASN_COUNTER32

			Case #SNMP_TYPE_COUNTER64
				ProcedureReturn #ASN_COUNTER64

			Case #SNMP_TYPE_GAUGE32
				ProcedureReturn #ASN_GAUGE32

			Case #SNMP_TYPE_TIMETICKS
				ProcedureReturn #ASN_TIMETICKS

			Case #SNMP_TYPE_OPAQUE
				ProcedureReturn #ASN_OPAQUE

			Case #SNMP_TYPE_NULL
				ProcedureReturn #ASN_NULL

		EndSelect

		ProcedureReturn -1
	EndProcedure
	
	
	; SNMP_ASNToValueType: Converts between internal ASN.1 tags, public SNMP value types, and readable type names.
	; It uses loaded MIB metadata when an OID is supplied and falls back to ASN.1 names otherwise.
	; Inputs:
	; - asnType.i: ASN.1 tag or value type.
	; Outputs: no output parameter.
	; Returns: public SNMP value type corresponding to the ASN.1 tag, or -1 for an unsupported tag.
	Procedure.i SNMP_ASNToValueType(asnType.i)

		; Choose the protocol or type-specific branch.
		Select asnType

			Case #ASN_INTEGER
				ProcedureReturn #SNMP_TYPE_INTEGER

			Case #ASN_OCTETSTRING
				ProcedureReturn #SNMP_TYPE_STRING

			Case #ASN_OID
				ProcedureReturn #SNMP_TYPE_OID

			Case #ASN_IPADDRESS
				ProcedureReturn #SNMP_TYPE_IPADDRESS

			Case #ASN_COUNTER32
				ProcedureReturn #SNMP_TYPE_COUNTER32

			Case #ASN_COUNTER64
				ProcedureReturn #SNMP_TYPE_COUNTER64

			Case #ASN_GAUGE32
				ProcedureReturn #SNMP_TYPE_GAUGE32

			Case #ASN_TIMETICKS
				ProcedureReturn #SNMP_TYPE_TIMETICKS

			Case #ASN_OPAQUE
				ProcedureReturn #SNMP_TYPE_OPAQUE

			Case #ASN_NULL
				ProcedureReturn #SNMP_TYPE_NULL

		EndSelect

		ProcedureReturn -1
	EndProcedure
	
	
	; SNMP_ASNTypeToString: Converts between internal ASN.1 tags, public SNMP value types, and readable type names.
	; It uses loaded MIB metadata when an OID is supplied and falls back to ASN.1 names otherwise.
	; Inputs:
	; - asnType.i: ASN.1 tag or value type.
	; Outputs: no output parameter.
	; Returns: readable ASN.1/SNMP type name; returns "Unknown" for unsupported tags.
	Procedure.s SNMP_ASNTypeToString(asnType.i)

		; Choose the protocol or type-specific branch.
		Select asnType
			Case #ASN_INTEGER
				ProcedureReturn "INTEGER"

			Case #ASN_OCTETSTRING
				ProcedureReturn "STRING"

			Case #ASN_OID
				ProcedureReturn "OBJECT IDENTIFIER"

			Case #ASN_IPADDRESS
				ProcedureReturn "IpAddress"

			Case #ASN_COUNTER32
				ProcedureReturn "Counter32"

			Case #ASN_GAUGE32
				ProcedureReturn "Gauge32"

			Case #ASN_TIMETICKS
				ProcedureReturn "TimeTicks"

			Case #ASN_COUNTER64
				ProcedureReturn "Counter64"

			Case #ASN_OPAQUE
				ProcedureReturn "Opaque"

			Case #ASN_NULL
				ProcedureReturn "NULL"
		EndSelect

		ProcedureReturn "Unknown"
	EndProcedure
	
	
	; SNMP_MIBTypeToString: Converts between internal ASN.1 tags, public SNMP value types, and readable type names.
	; It uses loaded MIB metadata when an OID is supplied and falls back to ASN.1 names otherwise.
	; Inputs:
	; - oid.s: dotted OID string.
	; - asnFallback.i: input value.
	; Outputs: no output parameter.
	; Returns: MIB textual convention/type name when known, otherwise the ASN.1 fallback type name.
	Procedure.s SNMP_MIBTypeToString(oid.s, asnFallback.i)

		If g_MIB_Initialized And MIB_KnowsOID(oid)
			Protected *n.MIB_Node = MIB_GetNodeByOID(oid)

			If *n\textualConvention <> ""
				ProcedureReturn *n\textualConvention
			EndIf

			; Choose the protocol or type-specific branch.
			Select *n\asnType
				Case #ASN_INTEGER      : ProcedureReturn "INTEGER"
				Case #ASN_OCTETSTRING  : ProcedureReturn "STRING"
				Case #ASN_COUNTER32    : ProcedureReturn "Counter32"
				Case #ASN_GAUGE32      : ProcedureReturn "Gauge32"
				Case #ASN_TIMETICKS    : ProcedureReturn "TimeTicks"
				Case #ASN_COUNTER64    : ProcedureReturn "Counter64"
				Case #ASN_IPADDRESS    : ProcedureReturn "IpAddress"
				Case #ASN_OPAQUE       : ProcedureReturn "Opaque"
			EndSelect
		EndIf

		ProcedureReturn SNMP_ASNTypeToString(asnFallback)
	EndProcedure
	
	
	; SNMP_ValueTypeString: Converts between internal ASN.1 tags, public SNMP value types, and readable type names.
	; It uses loaded MIB metadata when an OID is supplied and falls back to ASN.1 names otherwise.
	; Inputs:
	; - asnType.i: ASN.1 tag or value type.
	; Outputs: no output parameter.
	; Returns: readable ASN.1/SNMP type name for the supplied type tag.
	Procedure.s SNMP_ValueTypeString(asnType.i)
		ProcedureReturn SNMP_ASNTypeToString(asnType)
	EndProcedure
	
	
	; SNMP_ValueMibTypeString: Converts between internal ASN.1 tags, public SNMP value types, and readable type names.
	; It uses loaded MIB metadata when an OID is supplied and falls back to ASN.1 names otherwise.
	; Inputs:
	; - oid.s: dotted OID string.
	; - asnType.i: ASN.1 tag or value type.
	; Outputs: no output parameter.
	; Returns: MIB-aware type name for the OID, or ASN.1 type name when OID is empty or unknown.
	Procedure.s SNMP_ValueMibTypeString(oid.s, asnType.i)
		If oid = ""
			ProcedureReturn SNMP_ASNTypeToString(asnType)
		EndIf

		ProcedureReturn SNMP_MIBTypeToString(oid, asnType)
	EndProcedure
	
	
	; SNMP_OIDCompare: Performs numeric dotted-OID comparison or subtree membership checks.
	; It compares OID arcs as numbers rather than plain strings.
	; Inputs:
	; - oid1.s: input value.
	; - oid2.s: input value.
	; Outputs: no output parameter.
	; Returns: -1 when oid1 is lower, 1 when oid1 is higher, 0 when both OIDs are equal.
	Procedure.i SNMP_OIDCompare(oid1.s, oid2.s)

		Protected n1 = CountString(oid1, ".") + 1
		Protected n2 = CountString(oid2, ".") + 1
		Protected n, i
		Protected v1.q, v2.q

		If n1 < n2
			n = n1
		Else
			n = n2
		EndIf

		; Process each item in sequence.
		For i = 1 To n
			v1 = Val(StringField(oid1, i, "."))
			v2 = Val(StringField(oid2, i, "."))

			If v1 < v2
				ProcedureReturn -1
			ElseIf v1 > v2
				; Return success for this operation.
				ProcedureReturn 1
			EndIf
		Next

		If n1 < n2
			ProcedureReturn -1
		ElseIf n1 > n2
			ProcedureReturn 1
		EndIf

		; Return failure for the current path.
		ProcedureReturn 0

	EndProcedure
	
	
	; SNMP_OIDIsInSubtree: Performs numeric dotted-OID comparison or subtree membership checks.
	; It compares OID arcs as numbers rather than plain strings.
	; Inputs:
	; - baseOID.s: root OID used by WALK.
	; - oid.s: dotted OID string.
	; Outputs: no output parameter.
	; Returns: #True only when oid is a strict child of baseOID; #False for baseOID itself or outside OIDs.
	Procedure.i SNMP_OIDIsInSubtree(baseOID.s, oid.s)

		If baseOID = "" Or oid = ""
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf

		If oid = baseOID
			ProcedureReturn #False
		EndIf

		If Left(oid, Len(baseOID) + 1) = baseOID + "."
			; Return #True after successful completion.
			ProcedureReturn #True
		EndIf

		; Return #False for failed validation.
		ProcedureReturn #False

	EndProcedure


	; === Value formatting and debug helpers ===
	; HexDumpPro: Formats or validates raw decoded value bytes for readable output.
	; The VarBind decoder uses these helpers for OCTET STRING, MAC, TimeTicks, and debug rendering.
	; Inputs:
	; - *buf: pointer to the memory buffer being parsed or written.
	; - size.i: input value.
	; Outputs: updates *buf when used as output/in-out parameters.
	; Returns: multi-line offset/hex/ASCII dump string for the supplied memory range.
	Procedure.s HexDumpPro(*buf, size.i)

		Protected out$, hex$, ascii$, c.a
		Protected i, j

		; Process each item in sequence.
		For i = 0 To size - 1 Step 16
			out$ + RSet(Hex(i), 8, "0") + " "
			hex$ = ""
			ascii$ = ""

			For j = 0 To 15
				If i + j < size
					c = PeekA(*buf + i + j)
					hex$ + RSet(Hex(c & $FF), 2, "0") + " "
					If c >= 32 And c <= 126
						ascii$ + Chr(c)
					Else
						ascii$ + "."
					EndIf
				Else
					hex$ + "   "
					ascii$ + " "
				EndIf
			Next

			out$ + hex$ + " " + ascii$ + #CRLF$
		Next

		ProcedureReturn out$
	EndProcedure
	
	
	; HexDump: Formats or validates raw decoded value bytes for readable output.
	; The VarBind decoder uses these helpers for OCTET STRING, MAC, TimeTicks, and debug rendering.
	; Inputs:
	; - *buf: pointer to the memory buffer being parsed or written.
	; - len.i: input value.
	; Outputs: updates *buf when used as output/in-out parameters.
	; Returns: space-separated hexadecimal string, or an empty string for null/empty input.
	Procedure.s HexDump(*buf, len.i)

		Protected i, b.a
		Protected out.s = ""

		; Validate required pointers, handles, and sizes before use.
		If *buf = 0 Or len <= 0
			ProcedureReturn ""
		EndIf

		; Process each item in sequence.
		For i = 0 To len - 1
			b = PeekA(*buf + i) & $FF
			out + RSet(Hex(b), 2, "0")
			If i < len - 1
				out + " "
			EndIf
		Next

		ProcedureReturn out
	EndProcedure
	
	
	; IsValidUTF8: Formats or validates raw decoded value bytes for readable output.
	; The VarBind decoder uses these helpers for OCTET STRING, MAC, TimeTicks, and debug rendering.
	; Inputs:
	; - *buf: pointer to the memory buffer being parsed or written.
	; - len.i: input value.
	; Outputs: updates *buf when used as output/in-out parameters.
	; Returns: #True when the byte sequence is structurally valid UTF-8; #False otherwise.
	Procedure.i IsValidUTF8(*buf, len.i)

		Protected i = 0, c

		; Continue until the parser or state reaches its stop condition.
		While i < len
			c = PeekA(*buf + i) & $FF

			If c < $80
				i + 1

			ElseIf (c & $E0) = $C0
				If i + 1 >= len : ProcedureReturn #False : EndIf
				If (PeekA(*buf + i + 1) & $C0) <> $80 : ProcedureReturn #False : EndIf
				i + 2

			ElseIf (c & $F0) = $E0
				If i + 2 >= len : ProcedureReturn #False : EndIf
				If (PeekA(*buf + i + 1) & $C0) <> $80 : ProcedureReturn #False : EndIf
				If (PeekA(*buf + i + 2) & $C0) <> $80 : ProcedureReturn #False : EndIf
				i + 3

			ElseIf (c & $F8) = $F0
				If i + 3 >= len : ProcedureReturn #False : EndIf
				If (PeekA(*buf + i + 1) & $C0) <> $80 : ProcedureReturn #False : EndIf
				If (PeekA(*buf + i + 2) & $C0) <> $80 : ProcedureReturn #False : EndIf
				If (PeekA(*buf + i + 3) & $C0) <> $80 : ProcedureReturn #False : EndIf
				i + 4

			Else
				; Return #False for failed validation.
				ProcedureReturn #False
			EndIf

		Wend

		; Return #True after successful completion.
		ProcedureReturn #True
	EndProcedure
	
	
	; FormatMAC: Formats or validates raw decoded value bytes for readable output.
	; The VarBind decoder uses these helpers for OCTET STRING, MAC, TimeTicks, and debug rendering.
	; Inputs:
	; - *buf: pointer to the memory buffer being parsed or written.
	; - len.i: input value.
	; Outputs: updates *buf when used as output/in-out parameters.
	; Returns: colon-separated hexadecimal string, or an empty string for null/empty input.
	Procedure.s FormatMAC(*buf, len.i)

		Protected i, b.a
		Protected out.s = ""

		; Validate required pointers, handles, and sizes before use.
		If *buf = 0 Or len <= 0
			ProcedureReturn ""
		EndIf

		; Process each item in sequence.
		For i = 0 To len - 1
			b = PeekA(*buf + i) & $FF
			out + RSet(Hex(b), 2, "0")
			If i < len - 1
				out + ":"
			EndIf
		Next

		ProcedureReturn out
	EndProcedure
	
	
	; FormatOctetString: Formats or validates raw decoded value bytes for readable output.
	; The VarBind decoder uses these helpers for OCTET STRING, MAC, TimeTicks, and debug rendering.
	; Inputs:
	; - *buf: pointer to the memory buffer being parsed or written.
	; - len.i: input value.
	; Outputs: updates *buf when used as output/in-out parameters.
	; Returns: UTF-8 text, MAC-style text for 6 bytes, or hexadecimal dump depending on content.
	Procedure.s FormatOctetString(*buf, len.i)

		If IsValidUTF8(*buf, len)
			ProcedureReturn PeekS(*buf, len, #PB_UTF8)
		ElseIf len = 6
			ProcedureReturn FormatMAC(*buf, len)
		Else
			ProcedureReturn HexDump(*buf, len)
		EndIf
	EndProcedure
	
	
	; FormatBits: Formats or validates raw decoded value bytes for readable output.
	; The VarBind decoder uses these helpers for OCTET STRING, MAC, TimeTicks, and debug rendering.
	; Inputs:
	; - bits.q: input value.
	; Outputs: no output parameter.
	; Returns: scaled bit-rate string with two decimals and bps/Kbps/Mbps/Gbps/Tbps unit.
	Procedure.s FormatBits(bits.q)
		Protected value.d = bits
		Protected unit.s = "bps"

		If value >= 1e12
			value / 1e12
			unit = "Tbps"
		ElseIf value >= 1e9
			value / 1e9
			unit = "Gbps"
		ElseIf value >= 1e6
			value / 1e6
			unit = "Mbps"
		ElseIf value >= 1e3
			value / 1e3
			unit = "Kbps"
		EndIf

		ProcedureReturn StrD(value, 2) + " " + unit
	EndProcedure
	
	
	; FormatTimeTicks: Formats or validates raw decoded value bytes for readable output.
	; The VarBind decoder uses these helpers for OCTET STRING, MAC, TimeTicks, and debug rendering.
	; Inputs:
	; - ticks.q: input value.
	; Outputs: no output parameter.
	; Returns: uptime string formatted as optional days plus hh:mm:ss.
	Procedure.s FormatTimeTicks(ticks.q)
		Protected totalSeconds.q = ticks / 100
		Protected days.q = totalSeconds / 86400
		Protected hours.q = (totalSeconds % 86400) / 3600
		Protected minutes.q = (totalSeconds % 3600) / 60
		Protected seconds.q = totalSeconds % 60

		Protected result.s = ""

		If days > 0
			result + Str(days) + " days "
		EndIf

		result + RSet(Str(hours), 2, "0") + ":" +
		         RSet(Str(minutes), 2, "0") + ":" +
		         RSet(Str(seconds), 2, "0")

		ProcedureReturn result
	EndProcedure
	
	
	;-=== Cryptography and OpenSSL binding ===

	PrototypeC.i Proto_OSSL_PROVIDER_load(iCtx.i, sProvName.p-ascii)
	PrototypeC.i Proto_OSSL_PROVIDER_available(iCtx.i, sProvName.p-ascii)

	; SNMP_Init_OpenSSL: Loads libcrypto and resolves all OpenSSL symbols required by SNMPv3 auth/privacy.
	; It validates mandatory HMAC, hash, AES, and EVP functions and records optional MD5/DES availability.
	; Inputs:
	; - dllPath.s: input value.
	; Outputs: no output parameter.
	; Returns: 1 when libcrypto and mandatory symbols are loaded; 0 on library or symbol failure.
	Procedure.i SNMP_Init_OpenSSL(dllPath.s = "libcrypto-3-x64.dll")

		libcrypto = OpenLibrary(#PB_Any, dllPath)
		If libcrypto = 0
			Debug "ERROR: Unable to load libcrypto (" + dllPath + ")"
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		HMAC                = GetFunction(libcrypto, "HMAC")
		SHA1                = GetFunction(libcrypto, "SHA1")
		SHA256              = GetFunction(libcrypto, "SHA256")
		SHA384              = GetFunction(libcrypto, "SHA384")
		SHA512              = GetFunction(libcrypto, "SHA512")
		MD5					  = GetFunction(libcrypto, "MD5")
		EVP_sha1            = GetFunction(libcrypto, "EVP_sha1")
		EVP_sha256 			  = GetFunction(libcrypto, "EVP_sha256")
		EVP_sha384 			  = GetFunction(libcrypto, "EVP_sha384")
		EVP_sha512 			  = GetFunction(libcrypto, "EVP_sha512")

		EVP_aes_128_cfb128  = GetFunction(libcrypto, "EVP_aes_128_cfb128")
		EVP_aes_192_cfb128  = GetFunction(libcrypto, "EVP_aes_192_cfb128")
		EVP_aes_256_cfb128  = GetFunction(libcrypto, "EVP_aes_256_cfb128")

		EVP_EncryptInit_ex  = GetFunction(libcrypto, "EVP_EncryptInit_ex")
		EVP_EncryptUpdate   = GetFunction(libcrypto, "EVP_EncryptUpdate")
		EVP_EncryptFinal_ex = GetFunction(libcrypto, "EVP_EncryptFinal_ex")

		EVP_DecryptInit_ex  = GetFunction(libcrypto, "EVP_DecryptInit_ex")
		EVP_DecryptUpdate   = GetFunction(libcrypto, "EVP_DecryptUpdate")
		EVP_DecryptFinal_ex = GetFunction(libcrypto, "EVP_DecryptFinal_ex")

		EVP_CIPHER_CTX_new  = GetFunction(libcrypto, "EVP_CIPHER_CTX_new")
		EVP_CIPHER_CTX_free = GetFunction(libcrypto, "EVP_CIPHER_CTX_free")
		EVP_CIPHER_CTX_set_padding = GetFunction(libcrypto, "EVP_CIPHER_CTX_set_padding")

		OSSL_PROVIDER_load.Proto_OSSL_PROVIDER_load		 		= GetFunction(libCrypto, "OSSL_PROVIDER_load")
		OSSL_PROVIDER_available.Proto_OSSL_PROVIDER_available = GetFunction(libCrypto, "OSSL_PROVIDER_available")

		; Validate required pointers, handles, and sizes before use.
		If HMAC = 0 Or SHA1 = 0 Or EVP_sha1 = 0 Or EVP_sha256 = 0 Or EVP_aes_128_cfb128 = 0 Or
		   EVP_EncryptInit_ex = 0 Or EVP_EncryptUpdate = 0 Or EVP_EncryptFinal_ex = 0 Or
		   EVP_DecryptInit_ex = 0 Or EVP_DecryptUpdate = 0 Or EVP_DecryptFinal_ex = 0 Or
		   EVP_CIPHER_CTX_new = 0 Or EVP_CIPHER_CTX_free = 0

			Debug "ERROR: Mandatory OpenSSL symbols missing (SHA1/AES)"
			CloseLibrary(libcrypto)
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		EVP_md5     = GetFunction(libcrypto, "EVP_md5")
		EVP_des_cbc = GetFunction(libcrypto, "EVP_des_cbc")

		If EVP_md5 = 0
			Debug "INFO: EVP_md5 not available (MD5 auth disabled)"
		EndIf

		If EVP_des_cbc = 0
			Debug "INFO: EVP_des_cbc not available (DES privacy disabled)"
		EndIf

		Debug "OpenSSL initialized"
		; Return success for this operation.
		ProcedureReturn 1
	EndProcedure
	
	
	; EnsureLegacyProviderLoaded: Loads the OpenSSL default and legacy providers for MD5 or DES support.
	; It verifies legacy availability once and caches the result.
	; Inputs: none.
	; Outputs: no output parameter.
	; Returns: 1 when the OpenSSL legacy provider is available; 0 when it cannot be loaded.
	Procedure.i EnsureLegacyProviderLoaded()

		If g_OpenSSL_LegacyLoaded
			; Return success for this operation.
			ProcedureReturn 1
		EndIf

		If OSSL_PROVIDER_load = 0
			Debug "ERROR: OSSL_PROVIDER_load not available"
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		If OSSL_PROVIDER_available = 0
			Debug "ERROR: OSSL_PROVIDER_available not available"
		EndIf

		Protected legacyProv = OSSL_PROVIDER_load(0, "legacy")
		Protected defaultProv = OSSL_PROVIDER_load(0, "default")

		If legacyProv = 0
			Debug "ERROR: legacy provider load failed"
			ProcedureReturn 0
		EndIf

		If defaultProv = 0
			Debug "ERROR: default provider load failed"
			ProcedureReturn 0
		EndIf

		If OSSL_PROVIDER_available(0, "legacy")
			Debug "Legacy Provider available"
		Else
			Debug "ERROR: OpenSSL legacy provider could not be loaded (path or policy)"
			ProcedureReturn 0
		EndIf

		Debug "OpenSSL legacy provider loaded successfully"
		g_OpenSSL_LegacyLoaded = #True

		; Return success for this operation.
		ProcedureReturn 1
	EndProcedure
	
	
	; SNMP_EnsureOpenSSL: Initializes OpenSSL once using the configured path or default libcrypto name.
	; It updates g_OpenSSL_Initialized and fails if the library or required symbols cannot be loaded.
	; Inputs: none.
	; Outputs: no output parameter.
	; Returns: #True when OpenSSL is initialized or already ready; #False on initialization failure.
	Procedure.i SNMP_EnsureOpenSSL()

		If g_OpenSSL_Initialized
			; Return #True after successful completion.
			ProcedureReturn #True
		EndIf

		If g_OpenSSL_LibPath <> ""
			If SNMP_Init_OpenSSL(g_OpenSSL_LibPath) = 0
				g_OpenSSL_Initialized = #False
				; Return #False for failed validation.
				ProcedureReturn #False
			EndIf
		Else
			If SNMP_Init_OpenSSL() = 0
				g_OpenSSL_Initialized = #False
				ProcedureReturn #False
			EndIf
		EndIf

		g_OpenSSL_Initialized = #True
		Debug "SNMP: OpenSSL initialized"
		; Return #True after successful completion.
		ProcedureReturn #True
	EndProcedure
	
	
	; SNMP_OpenSSL_SetLibraryPath: Stores the libcrypto path to use before the first OpenSSL initialization.
	; It refuses changes after OpenSSL has already been initialized.
	; Inputs:
	; - path.s: path to libcrypto DLL.
	; Outputs: no output parameter.
	; Returns: #True when the path is stored; #False if OpenSSL is already initialized.
	Procedure.i SNMP_OpenSSL_SetLibraryPath(path.s)

		If g_OpenSSL_Initialized
			Debug "SNMP_OpenSSL_SetLibraryPath: OpenSSL already initialized"
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf

		g_OpenSSL_LibPath = path
		Debug "SNMP: OpenSSL library path set to " + path
		; Return #True after successful completion.
		ProcedureReturn #True
	EndProcedure
	
	
	; CRYPTO_PasswordToKey: Derives an SNMPv3 USM localized key from password and authoritative engineID.
	; It performs the 1 MB password digest and hashes Ku + engineID + Ku into *outKey.
	; Inputs:
	; - authProtocol.i: authentication protocol selecting hash/HMAC.
	; - *password: ASCII password bytes.
	; - passwordLen.i: password length.
	; - *engineID: binary authoritative engineID.
	; - engineLen.i: engineID length.
	; - *outKey: output derived key buffer.
	; Outputs: updates *password, *engineID, *outKey when used as output/in-out parameters.
	; Returns: 1 when the localized key is written to *outKey; 0 on unsupported protocol or allocation failure.
	Procedure.i CRYPTO_PasswordToKey(authProtocol.i, *password, passwordLen.i, *engineID, engineLen.i, *outKey)

		Protected hashLen.i
		Protected hashFn

		; Choose the protocol or type-specific branch.
		Select authProtocol
			Case #SNMP_AUTH_MD5
				hashLen = 16
				hashFn = MD5

			Case #SNMP_AUTH_SHA1
				hashLen = 20
				hashFn = SHA1

			Case #SNMP_AUTH_SHA256
				hashLen = 32
				hashFn = SHA256

			Case #SNMP_AUTH_SHA384
				hashLen = 48
				hashFn = SHA384

			Case #SNMP_AUTH_SHA512
				hashLen = 64
				hashFn = SHA512

			Default
				; Return failure for the current path.
				ProcedureReturn 0
		EndSelect

		Protected bufLen = 1048576
		; Allocate temporary memory owned by this procedure.
		Protected *buf = AllocateMemory(bufLen)
		If *buf = 0 : ProcedureReturn 0 : EndIf

		Protected i
		; Process each item in sequence.
		For i = 0 To bufLen - 1
			PokeA(*buf + i, PeekA(*password + (i % passwordLen)))
		Next

		; Allocate temporary memory owned by this procedure.
		Protected *ku = AllocateMemory(hashLen)
		If *ku = 0
			; Release temporary memory on this path.
			FreeMemory(*buf)
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		; Call a dynamically loaded OpenSSL function.
		CallCFunctionFast(hashFn, *buf, bufLen, *ku)
		; Release temporary memory on this path.
		FreeMemory(*buf)

		Protected totalLen = hashLen + engineLen + hashLen
		; Allocate temporary memory owned by this procedure.
		Protected *concat = AllocateMemory(totalLen)
		If *concat = 0
			; Release temporary memory on this path.
			FreeMemory(*ku)
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		; Copy raw bytes between buffers.
		CopyMemory(*ku, *concat, hashLen)
		CopyMemory(*engineID, *concat + hashLen, engineLen)
		CopyMemory(*ku, *concat + hashLen + engineLen, hashLen)

		; Call a dynamically loaded OpenSSL function.
		CallCFunctionFast(hashFn, *concat, totalLen, *outKey)

		; Release temporary memory on this path.
		FreeMemory(*ku)
		FreeMemory(*concat)

		; Return success for this operation.
		ProcedureReturn 1
	EndProcedure
	
	
	; CRYPTO_ExpandKey: Expands localized privacy key material to the cipher key length required by AES variants.
	; It copies the base key and repeatedly hashes previous material until *outKey is filled.
	; Inputs:
	; - authProtocol.i: authentication protocol selecting hash/HMAC.
	; - *baseKey: pointer parameter.
	; - baseLen.i: input value.
	; - neededLen.i: input value.
	; - *outKey: output derived key buffer.
	; Outputs: updates *baseKey, *outKey when used as output/in-out parameters.
	; Returns: 1 when *outKey is filled to neededLen; 0 on allocation failure or unsupported auth protocol.
	Procedure.i CRYPTO_ExpandKey(authProtocol.i, *baseKey, baseLen.i, neededLen.i, *outKey)

		Protected offset = 0
		Protected tmpKeyLen = baseLen
		; Allocate temporary memory owned by this procedure.
		Protected *tmpKey = AllocateMemory(baseLen)

		If *tmpKey = 0
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		; Copy raw bytes between buffers.
		CopyMemory(*baseKey, *tmpKey, baseLen)

		; Continue until the parser or state reaches its stop condition.
		While offset < neededLen

			Protected toCopy
			If tmpKeyLen < (neededLen - offset)
				toCopy = tmpKeyLen
			Else
				toCopy = neededLen - offset
			EndIf

			; Copy raw bytes between buffers.
			CopyMemory(*tmpKey, *outKey + offset, toCopy)
			offset + toCopy

			If offset < neededLen
				; Choose the protocol or type-specific branch.
				Select authProtocol

					Case #SNMP_AUTH_MD5
						; Call a dynamically loaded OpenSSL function.
						CallCFunctionFast(MD5, *tmpKey, tmpKeyLen, *tmpKey)
						tmpKeyLen = 16

					Case #SNMP_AUTH_SHA1
						CallCFunctionFast(SHA1, *tmpKey, tmpKeyLen, *tmpKey)
						tmpKeyLen = 20

					Case #SNMP_AUTH_SHA256
						CallCFunctionFast(SHA256, *tmpKey, tmpKeyLen, *tmpKey)
						tmpKeyLen = 32

					Case #SNMP_AUTH_SHA384
						CallCFunctionFast(SHA384, *tmpKey, tmpKeyLen, *tmpKey)
						tmpKeyLen = 48

					Case #SNMP_AUTH_SHA512
						CallCFunctionFast(SHA512, *tmpKey, tmpKeyLen, *tmpKey)
						tmpKeyLen = 64

					Default
						; Release temporary memory on this path.
						FreeMemory(*tmpKey)
						; Return failure for the current path.
						ProcedureReturn 0
				EndSelect
			EndIf

		Wend

		; Release temporary memory on this path.
		FreeMemory(*tmpKey)
		; Return success for this operation.
		ProcedureReturn 1
	EndProcedure
	
	
	; CRYPTO_HMAC: Computes an HMAC using the selected SNMPv3 authentication protocol.
	; It selects the OpenSSL EVP digest, calls HMAC, and verifies the produced digest length.
	; Inputs:
	; - authProtocol.i: authentication protocol selecting hash/HMAC.
	; - *key: HMAC or cipher key pointer.
	; - keyLen.i: key length in bytes.
	; - *data: input raw data pointer.
	; - dataLen.i: number of input data bytes.
	; - *out: caller-provided output buffer.
	; - expectedLen.i: expected output length.
	; Outputs: updates *key, *data, *out when used as output/in-out parameters.
	; Returns: 1 when HMAC succeeds and output length matches expectedLen; 0 on unsupported protocol or OpenSSL failure.
	Procedure.i CRYPTO_HMAC(authProtocol.i, *key, keyLen.i, *data, dataLen.i, *out, expectedLen.i)

		Protected evpFunc
		Protected md
		Protected outLen.l

		; Choose the protocol or type-specific branch.
		Select authProtocol
			Case #SNMP_AUTH_MD5 	  : evpFunc = EVP_md5
			Case #SNMP_AUTH_SHA1   : evpFunc = EVP_sha1
			Case #SNMP_AUTH_SHA256 : evpFunc = EVP_sha256
			Case #SNMP_AUTH_SHA384 : evpFunc = EVP_sha384
			Case #SNMP_AUTH_SHA512 : evpFunc = EVP_sha512
			Default
				; Return failure for the current path.
				ProcedureReturn 0
		EndSelect

		If evpFunc = 0
			ProcedureReturn 0
		EndIf

		md = CallCFunctionFast(evpFunc)
		If md = 0
			ProcedureReturn 0
		EndIf

		If CallCFunctionFast(HMAC, md, *key, keyLen, *data, dataLen, *out, @outLen) = 0
			ProcedureReturn 0
		EndIf

		If outLen <> expectedLen
			ProcedureReturn 0
		EndIf

		; Return success for this operation.
		ProcedureReturn 1
	EndProcedure
	
	
	; CRYPTO_GenerateSalt: Fills an eight-byte privacy salt with random bytes.
	; The salt is used as SNMPv3 privacy parameters for AES IV construction.
	; Inputs:
	; - *salt8: 8-byte privacy salt.
	; Outputs: updates *salt8 when used as output/in-out parameters.
	; Returns: no explicit return value; *salt8 receives eight random bytes.
	Procedure CRYPTO_GenerateSalt(*salt8)

		Protected i
		; Process each item in sequence.
		For i = 0 To 7
			PokeA(*salt8 + i, Random(255))
		Next

	EndProcedure
	
	
	; CRYPTO_GenerateDESSalt: Builds an eight-byte DES privacy salt from engineBoots and a local counter.
	; The counter is incremented after the salt is written.
	; Inputs:
	; - engineBoots.l: authoritative engineBoots.
	; - *counter.Long: in/out DES salt counter.
	; - *salt8: 8-byte privacy salt.
	; Outputs: updates *counter.Long, *salt8 when used as output/in-out parameters.
	; Returns: no explicit return value; *salt8 is written and *counter is incremented.
	Procedure CRYPTO_GenerateDESSalt(engineBoots.l, *counter.Long, *salt8)

		PokeA(*salt8 + 0, (engineBoots >> 24) & $FF)
		PokeA(*salt8 + 1, (engineBoots >> 16) & $FF)
		PokeA(*salt8 + 2, (engineBoots >> 8)  & $FF)
		PokeA(*salt8 + 3,  engineBoots        & $FF)

		PokeA(*salt8 + 4, (*counter >> 24) & $FF)
		PokeA(*salt8 + 5, (*counter >> 16) & $FF)
		PokeA(*salt8 + 6, (*counter >> 8)  & $FF)
		PokeA(*salt8 + 7,  *counter        & $FF)

		*counter\l + 1
	EndProcedure
	
	
	; CRYPTO_BuildAESIV: Builds the 16-byte AES privacy IV from engineBoots, engineTime, and salt.
	; The first eight bytes are boots/time and the last eight bytes are privParameters salt.
	; Inputs:
	; - engineBoots.l: authoritative engineBoots.
	; - engineTime.l: authoritative engineTime.
	; - *salt8: 8-byte privacy salt.
	; - *iv: pointer parameter.
	; Outputs: updates *salt8, *iv when used as output/in-out parameters.
	; Returns: no explicit return value; *iv receives the 16-byte AES privacy IV.
	Procedure CRYPTO_BuildAESIV(engineBoots.l, engineTime.l, *salt8, *iv)

		PokeA(*iv + 0, (engineBoots >> 24) & $FF)
		PokeA(*iv + 1, (engineBoots >> 16) & $FF)
		PokeA(*iv + 2, (engineBoots >> 8)  & $FF)
		PokeA(*iv + 3, engineBoots & $FF)

		PokeA(*iv + 4, (engineTime >> 24) & $FF)
		PokeA(*iv + 5, (engineTime >> 16) & $FF)
		PokeA(*iv + 6, (engineTime >> 8)  & $FF)
		PokeA(*iv + 7, engineTime & $FF)

		; Copy raw bytes between buffers.
		CopyMemory(*salt8, *iv + 8, 8)

	EndProcedure
	
	
	; CRYPTO_BuildDESIV: Builds the DES CBC IV by XORing the second half of the privacy key with the salt.
	; This follows the SNMPv3 DES privacy IV construction.
	; Inputs:
	; - *privKey16: localized privacy key buffer.
	; - *salt8: 8-byte privacy salt.
	; - *iv8: 8-byte DES IV buffer.
	; Outputs: updates *privKey16, *salt8, *iv8 when used as output/in-out parameters.
	; Returns: no explicit return value; *iv8 receives the derived DES IV.
	Procedure CRYPTO_BuildDESIV(*privKey16, *salt8, *iv8)

		; Copy raw bytes between buffers.
		CopyMemory(*privKey16 + 8, *iv8, 8)

		Protected i
		; Process each item in sequence.
		For i = 0 To 7
			PokeA(*iv8 + i, PeekA(*iv8 + i) ! PeekA(*salt8 + i))
		Next

	EndProcedure


	; CRYPTO_EncryptAES_CFB: Encrypts a ScopedPDU using AES CFB128 with the selected AES key size.
	; It selects AES-128, AES-192, or AES-256 and returns the ciphertext length.
	; Inputs:
	; - privProtocol: privacy protocol selecting cipher.
	; - *plain: plaintext input buffer.
	; - plainLen.i: plaintext length.
	; - *aesKey: AES key buffer.
	; - *iv16: 16-byte AES IV buffer.
	; - *out: caller-provided output buffer.
	; Outputs: updates *plain, *aesKey, *iv16, *out when used as output/in-out parameters.
	; Returns: number of ciphertext bytes written to *out, or 0 when the OpenSSL context cannot be created.
	Procedure.i CRYPTO_EncryptAES_CFB(privProtocol, *plain, plainLen.i, *aesKey, *iv16, *out)

		Protected ctx = CallCFunctionFast(EVP_CIPHER_CTX_new)
		Protected outLen1.l, outLen2.l
		Protected cipher

		If ctx = 0
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		; Choose the protocol or type-specific branch.
		Select privProtocol
			Case #SNMP_PRIV_AES
				cipher = EVP_aes_128_cfb128

			Case #SNMP_PRIV_AES192
				cipher = EVP_aes_192_cfb128

			Case #SNMP_PRIV_AES256
				cipher = EVP_aes_256_cfb128
		EndSelect

		; Call a dynamically loaded OpenSSL function.
		CallCFunctionFast(EVP_EncryptInit_ex, ctx, CallCFunctionFast(cipher), 0, *aesKey, *iv16)
		CallCFunctionFast(EVP_EncryptUpdate, ctx, *out, @outLen1, *plain, plainLen)
		CallCFunctionFast(EVP_EncryptFinal_ex, ctx, *out + outLen1, @outLen2)
		CallCFunctionFast(EVP_CIPHER_CTX_free, ctx)

		ProcedureReturn outLen1 + outLen2
	EndProcedure
	
	
	; CRYPTO_DecryptAES_CFB: Decrypts AES CFB128 encryptedPDU bytes with the selected AES key size.
	; It writes plaintext to *plainOut and returns the plaintext length.
	; Inputs:
	; - privProtocol: privacy protocol selecting cipher.
	; - *cipher: ciphertext input buffer.
	; - cipherLen.i: ciphertext length.
	; - *aesKey: AES key buffer.
	; - *iv16: 16-byte AES IV buffer.
	; - *plainOut: output plaintext buffer.
	; Outputs: updates *cipher, *aesKey, *iv16, *plainOut when used as output/in-out parameters.
	; Returns: number of plaintext bytes written to *plainOut, or 0 when the OpenSSL context cannot be created.
	Procedure.i CRYPTO_DecryptAES_CFB(privProtocol, *cipher, cipherLen.i, *aesKey, *iv16, *plainOut)

		Protected ctx = CallCFunctionFast(EVP_CIPHER_CTX_new)
		Protected outLen1.l, outLen2.l
		Protected cipher

		If ctx = 0
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		; Choose the protocol or type-specific branch.
		Select privProtocol
			Case #SNMP_PRIV_AES
				cipher = EVP_aes_128_cfb128

			Case #SNMP_PRIV_AES192
				cipher = EVP_aes_192_cfb128

			Case #SNMP_PRIV_AES256
				cipher = EVP_aes_256_cfb128
		EndSelect

		; Call a dynamically loaded OpenSSL function.
		CallCFunctionFast(EVP_DecryptInit_ex, ctx, CallCFunctionFast(cipher), 0, *aesKey, *iv16)
		CallCFunctionFast(EVP_DecryptUpdate, ctx, *plainOut, @outLen1, *cipher, cipherLen)
		CallCFunctionFast(EVP_DecryptFinal_ex, ctx, *plainOut + outLen1, @outLen2)
		CallCFunctionFast(EVP_CIPHER_CTX_free, ctx)

		ProcedureReturn outLen1 + outLen2
	EndProcedure
	
	
	; CRYPTO_EncryptDES_CBC: Encrypts a padded ScopedPDU with DES-CBC and OpenSSL padding disabled.
	; It requires the legacy provider and returns 0 if EVP initialization or encryption fails.
	; Inputs:
	; - *plain: plaintext input buffer.
	; - plainLen: input value.
	; - *privKey16: localized privacy key buffer.
	; - *iv8: 8-byte DES IV buffer.
	; - *out: caller-provided output buffer.
	; Outputs: updates *plain, *privKey16, *iv8, *out when used as output/in-out parameters.
	; Returns: number of ciphertext bytes written to *out, or 0 on DES/OpenSSL initialization or encryption failure.
	Procedure.i CRYPTO_EncryptDES_CBC(*plain, plainLen, *privKey16, *iv8, *out)

		Protected outLen1.l, outLen2.l
		Protected ret
		Protected ctx = CallCFunctionFast(EVP_CIPHER_CTX_new)

		ret = CallCFunctionFast(EVP_EncryptInit_ex, ctx, CallCFunctionFast(EVP_des_cbc), 0, *privKey16, *iv8)
		If ret = 0
			Debug "DES: EVP_EncryptInit_ex FAILED (legacy provider not loaded)"
			; Call a dynamically loaded OpenSSL function.
			CallCFunctionFast(EVP_CIPHER_CTX_free, ctx)
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		; Call a dynamically loaded OpenSSL function.
		CallCFunctionFast(EVP_CIPHER_CTX_set_padding, ctx, 0)

		ret = CallCFunctionFast(EVP_EncryptUpdate, ctx, *out, @outLen1, *plain, plainLen)
		If ret = 0
			Debug "DES: EVP_EncryptUpdate FAILED"
			CallCFunctionFast(EVP_CIPHER_CTX_free, ctx)
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		; Call a dynamically loaded OpenSSL function.
		CallCFunctionFast(EVP_EncryptFinal_ex, ctx, *out + outLen1, @outLen2)
		CallCFunctionFast(EVP_CIPHER_CTX_free, ctx)

		ProcedureReturn outLen1 + outLen2
	EndProcedure
	
	
	; CRYPTO_DecryptDES_CBC: Decrypts DES-CBC encryptedPDU bytes with OpenSSL padding disabled.
	; It writes plaintext to *plainOut and returns the number of decrypted bytes.
	; Inputs:
	; - *cipher: ciphertext input buffer.
	; - cipherLen.i: ciphertext length.
	; - *privKey16: localized privacy key buffer.
	; - *iv8: 8-byte DES IV buffer.
	; - *plainOut: output plaintext buffer.
	; Outputs: updates *cipher, *privKey16, *iv8, *plainOut when used as output/in-out parameters.
	; Returns: number of plaintext bytes written to *plainOut, or 0 when the OpenSSL context cannot be created.
	Procedure.i CRYPTO_DecryptDES_CBC(*cipher, cipherLen.i, *privKey16, *iv8, *plainOut)

		Protected ctx = CallCFunctionFast(EVP_CIPHER_CTX_new)
		Protected outLen1.l, outLen2.l

		If ctx = 0
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		; Call a dynamically loaded OpenSSL function.
		CallCFunctionFast(EVP_DecryptInit_ex, ctx, CallCFunctionFast(EVP_des_cbc), 0, *privKey16, *iv8)
		CallCFunctionFast(EVP_CIPHER_CTX_set_padding, ctx, 0)
		CallCFunctionFast(EVP_DecryptUpdate, ctx, *plainOut, @outLen1, *cipher, cipherLen)
		CallCFunctionFast(EVP_DecryptFinal_ex, ctx, *plainOut + outLen1, @outLen2)
		CallCFunctionFast(EVP_CIPHER_CTX_free, ctx)

		ProcedureReturn outLen1 + outLen2
	EndProcedure


	;-=== SNMPv3 USM parsing and discovery ===
	
	; USM_BuildSecurityParameters: Builds the SNMPv3 USM securityParameters OCTET STRING for the session.
	; It encodes engineID, boots, time, username, zeroed authParameters, and privacy salt as needed.
	; Inputs:
	; - *sess.SNMPSession: session state, security configuration, and transport handle.
	; - *salt8: 8-byte privacy salt.
	; Outputs: updates *sess.SNMPSession, *salt8 when used as output/in-out parameters.
	; Returns: ASN1Buffer pointer containing wrapped USM securityParameters; caller must free it with ASN1_FreeBuffer.
	Procedure.i USM_BuildSecurityParameters(*sess.SNMPSession, *salt8)

		Protected engineLen.i
		Protected *engineBin = HexStringToBinBuffer(*sess\engineID, @engineLen)
		Protected *usmEngineID.ASN1Buffer = EncodeASN1_OctetString(*engineBin, engineLen)
		Protected *usmBoots.ASN1Buffer = EncodeASN1_Integer(*sess\engineBoots)
		Protected *usmTime.ASN1Buffer  = EncodeASN1_Integer(*sess\engineTime)
		Protected userAscii$ = ConvertStringToAsciiBin(*sess\securityName)
		Protected *usmUser.ASN1Buffer = EncodeASN1_OctetString(@userAscii$, Len(userAscii$))

		Protected *usmAuth.ASN1Buffer
		Protected *usmPriv.ASN1Buffer
		Protected *zeroBuf

		Protected authParamLen = *sess\authParamLen

		; Choose the protocol or type-specific branch.
		Select *sess\securityLevel

			Case #SNMP_SEC_LEVEL_NOAUTH
				*usmAuth = EncodeASN1_OctetString(#Null, 0)
				*usmPriv = EncodeASN1_OctetString(#Null, 0)

			Case #SNMP_SEC_LEVEL_AUTHNOPRIV
				If authParamLen > 0
					; Allocate temporary memory owned by this procedure.
					*zeroBuf = AllocateMemory(authParamLen)
					; Clear or initialize a raw byte range.
					FillMemory(*zeroBuf, authParamLen, 0)
					*usmAuth = EncodeASN1_OctetString(*zeroBuf, authParamLen)
					; Release temporary memory on this path.
					FreeMemory(*zeroBuf)
				Else
					*usmAuth = EncodeASN1_OctetString(#Null, 0)
				EndIf
				*usmPriv = EncodeASN1_OctetString(#Null, 0)

			Case #SNMP_SEC_LEVEL_AUTHPRIV
				If authParamLen > 0
					; Allocate temporary memory owned by this procedure.
					*zeroBuf = AllocateMemory(authParamLen)
					; Clear or initialize a raw byte range.
					FillMemory(*zeroBuf, authParamLen, 0)
					*usmAuth = EncodeASN1_OctetString(*zeroBuf, authParamLen)
					; Release temporary memory on this path.
					FreeMemory(*zeroBuf)
				Else
					*usmAuth = EncodeASN1_OctetString(#Null, 0)
				EndIf

				If *salt8 = 0
					*usmPriv = EncodeASN1_OctetString(#Null, 0)
				Else
					*usmPriv = EncodeASN1_OctetString(*salt8, 8)
				EndIf

		EndSelect

		Protected *usmInner.ASN1Buffer = ASN1_NewBuffer()
		ASN1_PutBytes(*usmInner, *usmEngineID\data, *usmEngineID\size)
		ASN1_PutBytes(*usmInner, *usmBoots\data,    *usmBoots\size)
		ASN1_PutBytes(*usmInner, *usmTime\data,     *usmTime\size)
		ASN1_PutBytes(*usmInner, *usmUser\data,     *usmUser\size)
		ASN1_PutBytes(*usmInner, *usmAuth\data,     *usmAuth\size)
		ASN1_PutBytes(*usmInner, *usmPriv\data,     *usmPriv\size)

		Protected *usmSeq.ASN1Buffer = EncodeASN1_Sequence(*usmInner)
		Protected *wrapped.ASN1Buffer = EncodeASN1_OctetString(*usmSeq\data, *usmSeq\size)

		FreeMemory(*engineBin)
		; Release an ASN.1 buffer after its bytes are no longer needed.
		ASN1_FreeBuffer(*usmEngineID)
		ASN1_FreeBuffer(*usmBoots)
		ASN1_FreeBuffer(*usmTime)
		ASN1_FreeBuffer(*usmUser)
		ASN1_FreeBuffer(*usmAuth)
		ASN1_FreeBuffer(*usmPriv)
		ASN1_FreeBuffer(*usmInner)
		ASN1_FreeBuffer(*usmSeq)

		ProcedureReturn *wrapped

	EndProcedure
	
	
	; USM_ParseSecurityParametersSafe: Parses SNMPv3 USM securityParameters into offsets, lengths, and decoded values.
	; It extracts engineID, boots, time, username, authParameters, and privParameters without extra copies.
	; Inputs:
	; - *msg: pointer to an encoded SNMP message.
	; - msgLen.i: number of valid bytes in *msg.
	; - *out.USM_ParsedSecurityParameters: output USM metadata structure.
	; Outputs: updates *msg, *out.USM_ParsedSecurityParameters when used as output/in-out parameters.
	; Returns: #True when all USM fields are parsed into *out; #False on malformed or incomplete securityParameters.
	Procedure.i USM_ParseSecurityParametersSafe(*msg, msgLen.i, *out.USM_ParsedSecurityParameters)

		Protected off.INTEGER, usmEnd.INTEGER, tmpOff.INTEGER, tmpLen.INTEGER, value.INTEGER
		Protected i

		; Validate required pointers, handles, and sizes before use.
		If *msg = 0 Or msgLen <= 0 Or *out = 0
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf

		ClearStructure(*out, USM_ParsedSecurityParameters)

		If USM_OpenSecurityParametersSafe(*msg, msgLen, off, usmEnd) = #False
			ProcedureReturn #False
		EndIf

		*out\usmSequenceValueOffset = off\i
		*out\usmEnd 					 = usmEnd\i
		*out\usmSequenceLen 			 = usmEnd\i - off\i

		; Read an OCTET STRING field while keeping zero-copy metadata.
		If ASN1_ReadOctetStringMetaSafe(*msg, usmEnd\i, off, tmpOff, tmpLen) = #False
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf

		*out\engineIDOffset = tmpOff\i
		*out\engineIDLen    = tmpLen\i

		*out\engineID = ""
		; Process each item in sequence.
		For i = 0 To tmpLen\i - 1
			*out\engineID + RSet(Hex(PeekA(*msg + tmpOff\i + i) & $FF), 2, "0")
		Next

		; Read a complete INTEGER field from USM.
		If ASN1_ReadIntegerTLVSafe(*msg, usmEnd\i, off, value) = #False
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf
		*out\engineBoots = value\i

		; Read a complete INTEGER field from USM.
		If ASN1_ReadIntegerTLVSafe(*msg, usmEnd\i, off, value) = #False
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf
		*out\engineTime = value\i

		; Read an OCTET STRING field while keeping zero-copy metadata.
		If ASN1_ReadOctetStringMetaSafe(*msg, usmEnd\i, off, tmpOff, tmpLen) = #False
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf

		*out\userNameOffset = tmpOff\i
		*out\userNameLen    = tmpLen\i

		If tmpLen\i > 0
			*out\userName = PeekS(*msg + tmpOff\i, tmpLen\i, #PB_Ascii)
		Else
			*out\userName = ""
		EndIf

		; Read an OCTET STRING field while keeping zero-copy metadata.
		If ASN1_ReadOctetStringMetaSafe(*msg, usmEnd\i, off, tmpOff, tmpLen) = #False
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf

		*out\authParametersOffset = tmpOff\i
		*out\authParametersLen    = tmpLen\i

		; Read an OCTET STRING field while keeping zero-copy metadata.
		If ASN1_ReadOctetStringMetaSafe(*msg, usmEnd\i, off, tmpOff, tmpLen) = #False
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf

		*out\privParametersOffset = tmpOff\i
		*out\privParametersLen    = tmpLen\i

		If off\i <> usmEnd\i
			ProcedureReturn #False
		EndIf

		; Return #True after successful completion.
		ProcedureReturn #True

	EndProcedure
	
	
	; USM_ExtractVersion: Reads the SNMP version INTEGER from the outer message SEQUENCE.
	; It returns -1 when the packet header is malformed or incomplete.
	; Inputs:
	; - *msg: pointer to an encoded SNMP message.
	; - msgLen.i: number of valid bytes in *msg.
	; Outputs: updates *msg when used as output/in-out parameters.
	; Returns: SNMP version integer, or -1 when the message header is malformed.
	Procedure.i USM_ExtractVersion(*msg, msgLen.i)

		Protected off.INTEGER, tag.INTEGER, length.INTEGER, version.INTEGER

		off\i = 0

		If ASN1_ReadTagSafe(*msg, msgLen, off, tag) = #False Or tag\i <> #ASN_SEQUENCE : ProcedureReturn -1 : EndIf
		If ASN1_ReadLengthSafe(*msg, msgLen, off, length) = #False 							 : ProcedureReturn -1 : EndIf

		If ASN1_ReadTagSafe(*msg, msgLen, off, tag) = #False Or tag\i <> #ASN_INTEGER : ProcedureReturn -1 : EndIf
		If ASN1_ReadIntegerSafe(*msg, msgLen, off, version) = #False 						: ProcedureReturn -1 : EndIf

		ProcedureReturn version\i

	EndProcedure
	
	
	; USM_ExtractMsgDataTag: Locates msgData in an SNMPv3 message and returns its ASN.1 tag.
	; The tag distinguishes plaintext ScopedPDU SEQUENCE from encryptedPDU OCTET STRING.
	; Inputs:
	; - *msg: pointer to an encoded SNMP message.
	; - msgLen.i: number of valid bytes in *msg.
	; - *msgDataOffset.INTEGER: pointer parameter.
	; Outputs: updates *msg, *msgDataOffset.INTEGER when used as output/in-out parameters.
	; Returns: ASN.1 tag of msgData and *msgDataOffset set to it; -1 when the message is malformed.
	Procedure.i USM_ExtractMsgDataTag(*msg, msgLen.i, *msgDataOffset.INTEGER)

		Protected off.INTEGER, tag.INTEGER, length.INTEGER

		off\i = 0

		If ASN1_ReadTagSafe(*msg, msgLen, @off, @tag) = #False Or tag\i <> #ASN_SEQUENCE : ProcedureReturn -1 : EndIf
		If ASN1_ReadLengthSafe(*msg, msgLen, @off, @length) = #False : ProcedureReturn -1 : EndIf

		If ASN1_ReadTagSafe(*msg, msgLen, @off, @tag) = #False Or tag\i <> #ASN_INTEGER : ProcedureReturn -1 : EndIf
		Protected version.INTEGER
		If ASN1_ReadIntegerSafe(*msg, msgLen, @off, @version) = #False : ProcedureReturn -1 : EndIf

		If ASN1_ReadTagSafe(*msg, msgLen, @off, @tag) = #False Or tag\i <> #ASN_SEQUENCE : ProcedureReturn -1 : EndIf
		If ASN1_ReadLengthSafe(*msg, msgLen, @off, @length) = #False : ProcedureReturn -1 : EndIf

		off\i + length\i

		If off\i > msgLen : ProcedureReturn -1 : EndIf

		If ASN1_ReadTagSafe(*msg, msgLen, @off, @tag) = #False Or tag\i <> #ASN_OCTETSTRING : ProcedureReturn -1 : EndIf
		If ASN1_ReadLengthSafe(*msg, msgLen, @off, @length) = #False : ProcedureReturn -1 : EndIf

		off\i + length\i

		If off\i >= msgLen : ProcedureReturn -1 : EndIf

		*msgDataOffset\i = off\i

		ProcedureReturn PeekA(*msg + off\i) & $FF

	EndProcedure
	
	
	; USM_GetEncryptedPDUValuePtr: Returns a pointer and length for the encryptedPDU OCTET STRING value.
	; The pointer references the original packet and must not be freed.
	; Inputs:
	; - *msg: pointer to an encoded SNMP message.
	; - msgLen.i: number of valid bytes in *msg.
	; - *cipherLen.INTEGER: output encryptedPDU length.
	; Outputs: updates *msg, *cipherLen.INTEGER when used as output/in-out parameters.
	; Returns: pointer to encryptedPDU value bytes and *cipherLen set; 0 on malformed input or plaintext msgData.
	Procedure.i USM_GetEncryptedPDUValuePtr(*msg, msgLen.i, *cipherLen.INTEGER)
		Protected off.INTEGER, tag.INTEGER, length.INTEGER, value.INTEGER

		; Validate required pointers, handles, and sizes before use.
		If *msg = 0 Or msgLen <= 0 Or *cipherLen = 0 : ProcedureReturn 0 : EndIf
		off\i = 0
		If ASN1_ExpectTagSafe(*msg, msgLen, off, #ASN_SEQUENCE) = #False 	: ProcedureReturn 0 : EndIf
		If ASN1_ReadLengthSafe(*msg, msgLen, off, length) = #False 			: ProcedureReturn 0 : EndIf
		If ASN1_ExpectTagSafe(*msg, msgLen, off, #ASN_INTEGER) = #False 	: ProcedureReturn 0 : EndIf
		If ASN1_ReadIntegerSafe(*msg, msgLen, off, value) = #False 			: ProcedureReturn 0 : EndIf
		If ASN1_SkipTLVSafe(*msg, msgLen, off, #ASN_SEQUENCE) = #False 	: ProcedureReturn 0 : EndIf
		If ASN1_SkipTLVSafe(*msg, msgLen, off, #ASN_OCTETSTRING) = #False : ProcedureReturn 0 : EndIf
		If ASN1_ReadTagSafe(*msg, msgLen, off, tag) = #False Or tag\i <> #ASN_OCTETSTRING : ProcedureReturn 0 : EndIf
		If ASN1_ReadLengthSafe(*msg, msgLen, off, length) = #False 			: ProcedureReturn 0 : EndIf

		; Reject invalid length or failed-operation states.
		If length\i <= 0 Or off\i + length\i > msgLen : ProcedureReturn 0 : EndIf
		*cipherLen\i = length\i

		ProcedureReturn *msg + off\i
	EndProcedure
	
	
	; USM_ExtractRequestId_V2c: Extracts request-id from an SNMP v1/v2c GetResponse packet.
	; It validates the outer message, community field, response PDU tag, and request-id INTEGER.
	; Inputs:
	; - *msg: pointer to an encoded SNMP message.
	; - msgLen.i: number of valid bytes in *msg.
	; Outputs: updates *msg when used as output/in-out parameters.
	; Returns: response request-id, or -1 when the v1/v2c response structure is invalid.
	Procedure.i USM_ExtractRequestId_V2c(*msg, msgLen.i)

		Protected off.INTEGER, tag.INTEGER, length.INTEGER, value.INTEGER

		off\i = 0

		If ASN1_ReadTagSafe(*msg, msgLen, off, tag) = #False Or tag\i <> #ASN_SEQUENCE : ProcedureReturn -1 : EndIf
		If ASN1_ReadLengthSafe(*msg, msgLen, off, length) = #False 							 : ProcedureReturn -1 : EndIf

		If ASN1_ReadTagSafe(*msg, msgLen, off, tag) = #False Or tag\i <> #ASN_INTEGER  : ProcedureReturn -1 : EndIf
		If ASN1_ReadIntegerSafe(*msg, msgLen, off, value) = #False 							 : ProcedureReturn -1 : EndIf

		If ASN1_ReadTagSafe(*msg, msgLen, off, tag) = #False Or tag\i <> #ASN_OCTETSTRING : ProcedureReturn -1 : EndIf
		If ASN1_ReadLengthSafe(*msg, msgLen, off, length) = #False 								 : ProcedureReturn -1 : EndIf

		off\i + length\i

		If off\i > msgLen : ProcedureReturn -1 : EndIf

		If ASN1_ReadTagSafe(*msg, msgLen, off, tag) = #False 			: ProcedureReturn -1 : EndIf
		If tag\i <> #PDU_RESPONSE 												: ProcedureReturn -1 : EndIf
		If ASN1_ReadLengthSafe(*msg, msgLen, off, length) = #False 	: ProcedureReturn -1 : EndIf

		If ASN1_ReadTagSafe(*msg, msgLen, off, tag) = #False Or tag\i <> #ASN_INTEGER : ProcedureReturn -1 : EndIf
		If ASN1_ReadIntegerSafe(*msg, msgLen, off, value) = #False 							: ProcedureReturn -1 : EndIf

		ProcedureReturn value\i

	EndProcedure
	
	
	; USM_ExtractRequestId_FromScopedPDU: Extracts request-id from the PDU inside a plaintext SNMPv3 ScopedPDU.
	; It skips contextEngineID and contextName, validates the PDU tag, and reads the request-id.
	; Inputs:
	; - *scoped: pointer to a plaintext ScopedPDU TLV.
	; - scopedLen.i: ScopedPDU length.
	; Outputs: updates *scoped when used as output/in-out parameters.
	; Returns: request-id from the embedded ScopedPDU PDU, or -1 when parsing fails.
	Procedure.i USM_ExtractRequestId_FromScopedPDU(*scoped, scopedLen.i)

		Protected off.INTEGER, tag.INTEGER, length.INTEGER, requestId.INTEGER

		off\i = 0

		If ASN1_ReadTagSafe(*scoped, scopedLen, off, tag) = #False Or tag\i <> #ASN_SEQUENCE 	: ProcedureReturn -1 : EndIf
		If ASN1_ReadLengthSafe(*scoped, scopedLen, off, length) = #False 								: ProcedureReturn -1 : EndIf

		If ASN1_ReadTagSafe(*scoped, scopedLen, off, tag) = #False Or tag\i <> #ASN_OCTETSTRING : ProcedureReturn -1 : EndIf
		If ASN1_ReadLengthSafe(*scoped, scopedLen, off, length) = #False 								 : ProcedureReturn -1 : EndIf

		off\i + length\i

		If off\i > scopedLen : ProcedureReturn -1 : EndIf

		If ASN1_ReadTagSafe(*scoped, scopedLen, off, tag) = #False Or tag\i <> #ASN_OCTETSTRING : ProcedureReturn -1 : EndIf
		If ASN1_ReadLengthSafe(*scoped, scopedLen, off, length) = #False 								 : ProcedureReturn -1 : EndIf

		off\i + length\i

		If off\i > scopedLen : ProcedureReturn -1 : EndIf

		If ASN1_ReadTagSafe(*scoped, scopedLen, off, tag) = #False 			: ProcedureReturn -1 : EndIf
		If (tag\i & $A0) <> $A0 														: ProcedureReturn -1 : EndIf
		If ASN1_ReadLengthSafe(*scoped, scopedLen, off, length) = #False 	: ProcedureReturn -1 : EndIf

		If ASN1_ReadTagSafe(*scoped, scopedLen, off, tag) = #False Or tag\i <> #ASN_INTEGER : ProcedureReturn -1 : EndIf
		If ASN1_ReadIntegerSafe(*scoped, scopedLen, off, requestId) = #False 					: ProcedureReturn -1 : EndIf

		ProcedureReturn requestId\i

	EndProcedure
	
	
	; USM_FindAuthParameters: Finds the authParameters value offset and length inside USM securityParameters.
	; Callers use this field to zero, compare, or inject the truncated HMAC.
	; Inputs:
	; - *msg: pointer to an encoded SNMP message.
	; - msgLen.i: number of valid bytes in *msg.
	; - *authOff.INTEGER: output offset of authParameters bytes.
	; - *authLen.INTEGER: output length of authParameters bytes.
	; Outputs: updates *msg, *authOff.INTEGER, *authLen.INTEGER when used as output/in-out parameters.
	; Returns: #True when auth offset and length are returned; #False when USM parsing fails.
	Procedure.i USM_FindAuthParameters(*msg, msgLen.i, *authOff.INTEGER, *authLen.INTEGER)

		Protected usm.USM_ParsedSecurityParameters

		; Validate required pointers, handles, and sizes before use.
		If *authOff = 0 Or *authLen = 0
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf

		If USM_ParseSecurityParametersSafe(*msg, msgLen, @usm) = #False
			ProcedureReturn #False
		EndIf

		*authOff\i = usm\authParametersOffset
		*authLen\i = usm\authParametersLen

		; Return #True after successful completion.
		ProcedureReturn #True

	EndProcedure


	;-=== ScopedPDU decoding ===
	
	; ScopedPDU_ParseVarBindList: Validates a plaintext ScopedPDU and decodes the embedded response/report PDU.
	; It skips contextEngineID/contextName, opens the PDU, then parses the VarBindList.
	; Inputs:
	; - *scoped: pointer to a plaintext ScopedPDU TLV.
	; - scopedLen.i: ScopedPDU length.
	; - *resp.SNMP_Response: output response structure populated with decoded values.
	; Outputs: updates *scoped, *resp.SNMP_Response when used as output/in-out parameters.
	; Returns: 1 when the ScopedPDU and VarBindList decode successfully; 0 on validation or parse failure.
	Procedure.i ScopedPDU_ParseVarBindList(*scoped, scopedLen.i, *resp.SNMP_Response)

		Protected off.INTEGER, tag.INTEGER, length.INTEGER
		Protected pduLen.i
		Protected *pdu

		; Validate required pointers, handles, and sizes before use.
		If *scoped = 0 Or scopedLen <= 0 Or *resp = 0 : ProcedureReturn 0 : EndIf

		off\i = 0

		If ASN1_ReadTagSafe(*scoped, scopedLen, off, tag) = #False Or tag\i <> #ASN_SEQUENCE : ProcedureReturn 0 : EndIf
		If ASN1_ReadLengthSafe(*scoped, scopedLen, off, length) = #False 							 : ProcedureReturn 0 : EndIf

		If ASN1_ReadTagSafe(*scoped, scopedLen, off, tag) = #False Or tag\i <> #ASN_OCTETSTRING : ProcedureReturn 0 : EndIf
		If ASN1_ReadLengthSafe(*scoped, scopedLen, off, length) = #False 								 : ProcedureReturn 0 : EndIf

		off\i + length\i

		If off\i > scopedLen : ProcedureReturn 0 : EndIf

		If ASN1_ReadTagSafe(*scoped, scopedLen, off, tag) = #False Or tag\i <> #ASN_OCTETSTRING : ProcedureReturn 0 : EndIf
		If ASN1_ReadLengthSafe(*scoped, scopedLen, off, length) = #False 								 : ProcedureReturn 0 : EndIf

		off\i + length\i

		If off\i > scopedLen : ProcedureReturn 0 : EndIf

		If ASN1_ReadTagSafe(*scoped, scopedLen, off, tag) = #False 			: ProcedureReturn 0 : EndIf
		If (tag\i & $A0) <> $A0															: ProcedureReturn 0 : EndIf
		If ASN1_ReadLengthSafe(*scoped, scopedLen, off, length) = #False 	: ProcedureReturn 0 : EndIf

		pduLen = length\i
		*pdu = *scoped + off\i

		; Reject invalid length or failed-operation states.
		If pduLen <= 0 Or off\i + pduLen > scopedLen 		: ProcedureReturn 0 : EndIf

		If SNMP_ParseVarBindList(*pdu, pduLen, *resp) = 0 	: ProcedureReturn 0 : EndIf

		; Return success for this operation.
		ProcedureReturn 1

	EndProcedure


	;-=== SNMPv3 USM parsing and discovery ===
	
	; USM_EngineIdDiscovery: Sends an unauthenticated SNMPv3 discovery request and stores authoritative engine data.
	; It builds an empty-engineID reportable request, receives the REPORT, and saves engineID/boots/time.
	; Inputs:
	; - *sess.SNMPSession: session state, security configuration, and transport handle.
	; Outputs: updates *sess.SNMPSession when used as output/in-out parameters.
	; Returns: 1 when authoritative engineID/boots/time are discovered and stored; 0 on send, receive, or parse failure.
	Procedure.i USM_EngineIdDiscovery(*sess.SNMPSession)

		If SNMP_OpenUDPIfNeeded(*sess) = 0
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		Protected *version.ASN1Buffer = EncodeASN1_Integer(#SNMP_VERSION_3)

		Protected msgId.i = *sess\nextMsgId
		*sess\nextMsgId + 1
		Protected *msgID.ASN1Buffer       = EncodeASN1_Integer(msgId)
		Protected *msgMax.ASN1Buffer      = EncodeASN1_Integer(#SNMP_UDP_MAX_PACKET_SIZE)
		Protected flag$                   = Chr($04)
		Protected *msgFlags.ASN1Buffer    = EncodeASN1_OctetString(@flag$, 1)
		Protected *msgSecModel.ASN1Buffer = EncodeASN1_Integer(3)

		Protected *hdrContent.ASN1Buffer = ASN1_NewBuffer()
		ASN1_PutBytes(*hdrContent, *msgID\data,       *msgID\size)
		ASN1_PutBytes(*hdrContent, *msgMax\data,      *msgMax\size)
		ASN1_PutBytes(*hdrContent, *msgFlags\data,    *msgFlags\size)
		ASN1_PutBytes(*hdrContent, *msgSecModel\data, *msgSecModel\size)

		; Release an ASN.1 buffer after its bytes are no longer needed.
		ASN1_FreeBuffer(*msgID)
		ASN1_FreeBuffer(*msgMax)
		ASN1_FreeBuffer(*msgFlags)
		ASN1_FreeBuffer(*msgSecModel)

		Protected *headerData.ASN1Buffer = EncodeASN1_Sequence(*hdrContent)
		ASN1_FreeBuffer(*hdrContent)

		Protected *uEng.ASN1Buffer  = EncodeASN1_OctetString(#Null, 0)
		Protected *uBoot.ASN1Buffer = EncodeASN1_Integer(0)
		Protected *uTime.ASN1Buffer = EncodeASN1_Integer(0)
		Protected *uUser.ASN1Buffer = EncodeASN1_OctetString(#Null, 0)
		Protected *uAuth.ASN1Buffer = EncodeASN1_OctetString(#Null, 0)
		Protected *uPriv.ASN1Buffer = EncodeASN1_OctetString(#Null, 0)

		Protected *usmInner.ASN1Buffer = ASN1_NewBuffer()
		ASN1_PutBytes(*usmInner, *uEng\data,  *uEng\size)
		ASN1_PutBytes(*usmInner, *uBoot\data, *uBoot\size)
		ASN1_PutBytes(*usmInner, *uTime\data, *uTime\size)
		ASN1_PutBytes(*usmInner, *uUser\data, *uUser\size)
		ASN1_PutBytes(*usmInner, *uAuth\data, *uAuth\size)
		ASN1_PutBytes(*usmInner, *uPriv\data, *uPriv\size)

		ASN1_FreeBuffer(*uEng)
		ASN1_FreeBuffer(*uBoot)
		ASN1_FreeBuffer(*uTime)
		ASN1_FreeBuffer(*uUser)
		ASN1_FreeBuffer(*uAuth)
		ASN1_FreeBuffer(*uPriv)

		Protected *usmSeq.ASN1Buffer     = EncodeASN1_Sequence(*usmInner)
		Protected *usmWrapped.ASN1Buffer = EncodeASN1_OctetString(*usmSeq\data, *usmSeq\size)
		ASN1_FreeBuffer(*usmInner)
		ASN1_FreeBuffer(*usmSeq)

		Protected *ctxEngine.ASN1Buffer = EncodeASN1_OctetString(#Null, 0)
		Protected *ctxName.ASN1Buffer   = EncodeASN1_OctetString(#Null, 0)

		Protected *vbList.ASN1Buffer = ASN1_NewBuffer()
		ASN1_PutByte(*vbList, #ASN_SEQUENCE)
		ASN1_PutByte(*vbList, 0)

		Protected discoveryReqId.i = *sess\nextDiscoveryReqId
		*sess\nextDiscoveryReqId + 1
		Protected *reqID.ASN1Buffer     = EncodeASN1_Integer(discoveryReqId)
		Protected *errStatus.ASN1Buffer = EncodeASN1_Integer(0)
		Protected *errIndex.ASN1Buffer  = EncodeASN1_Integer(0)

		Protected *pduContent.ASN1Buffer = ASN1_NewBuffer()
		ASN1_PutBytes(*pduContent, *reqID\data,     *reqID\size)
		ASN1_PutBytes(*pduContent, *errStatus\data, *errStatus\size)
		ASN1_PutBytes(*pduContent, *errIndex\data,  *errIndex\size)
		ASN1_PutBytes(*pduContent, *vbList\data,    *vbList\size)

		Protected *pdu.ASN1Buffer = EncodeASN1_ContextPDU(#PDU_GET, *pduContent)

		Protected *scopedContent.ASN1Buffer = ASN1_NewBuffer()
		ASN1_PutBytes(*scopedContent, *ctxEngine\data, *ctxEngine\size)
		ASN1_PutBytes(*scopedContent, *ctxName\data,   *ctxName\size)
		ASN1_PutBytes(*scopedContent, *pdu\data,       *pdu\size)

		ASN1_FreeBuffer(*ctxEngine)
		ASN1_FreeBuffer(*ctxName)
		ASN1_FreeBuffer(*vbList)
		ASN1_FreeBuffer(*reqID)
		ASN1_FreeBuffer(*errStatus)
		ASN1_FreeBuffer(*errIndex)
		ASN1_FreeBuffer(*pduContent)
		ASN1_FreeBuffer(*pdu)

		Protected *scopedPDU.ASN1Buffer = EncodeASN1_Sequence(*scopedContent)
		ASN1_FreeBuffer(*scopedContent)

		Protected *msgContent.ASN1Buffer = ASN1_NewBuffer()
		ASN1_PutBytes(*msgContent, *version\data,     *version\size)
		ASN1_PutBytes(*msgContent, *headerData\data,  *headerData\size)
		ASN1_PutBytes(*msgContent, *usmWrapped\data,  *usmWrapped\size)
		ASN1_PutBytes(*msgContent, *scopedPDU\data,   *scopedPDU\size)

		ASN1_FreeBuffer(*version)
		ASN1_FreeBuffer(*headerData)
		ASN1_FreeBuffer(*usmWrapped)
		ASN1_FreeBuffer(*scopedPDU)

		Protected *finalMsg.ASN1Buffer = EncodeASN1_Sequence(*msgContent)
		ASN1_FreeBuffer(*msgContent)

		If *sess\udpsocket = 0
			ASN1_FreeBuffer(*finalMsg)
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		Protected inSize = #SNMP_UDP_MAX_PACKET_SIZE
		; Allocate temporary memory owned by this procedure.
		Protected *in = AllocateMemory(inSize)
		If *in = 0
			; Release an ASN.1 buffer after its bytes are no longer needed.
			ASN1_FreeBuffer(*finalMsg)
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		; Reject invalid length or failed-operation states.
		If SNMP_SendUDP(*sess\udpsocket, *finalMsg) <= 0
			; Release temporary memory on this path.
			FreeMemory(*in)
			; Release an ASN.1 buffer after its bytes are no longer needed.
			ASN1_FreeBuffer(*finalMsg)
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf
		; Release an ASN.1 buffer after its bytes are no longer needed.
		ASN1_FreeBuffer(*finalMsg)

		Protected recvLen = SNMP_ReceiveUDP(*sess\udpsocket, *in, inSize, *sess\discoveryTimeoutMs)

		; Reject invalid length or failed-operation states.
		If recvLen <= 0
			; Release temporary memory on this path.
			FreeMemory(*in)
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		Protected usm.USM_ParsedSecurityParameters

		If USM_ParseSecurityParametersSafe(*in, recvLen, @usm) = #False
			; Release temporary memory on this path.
			FreeMemory(*in)
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		If usm\engineID = "" Or usm\engineBoots < 0 Or usm\engineTime < 0
			; Release temporary memory on this path.
			FreeMemory(*in)
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		*sess\engineID    = usm\engineID
		*sess\engineBoots = usm\engineBoots
		*sess\engineTime  = usm\engineTime

		; Release temporary memory on this path.
		FreeMemory(*in)

		; Return success for this operation.
		ProcedureReturn 1
	EndProcedure


	;-=== SNMP helpers and public utilities ===
	
	; SNMP_BuildScopedPDU: Builds the SNMPv3 plaintext ScopedPDU for GET, GETNEXT, or GETBULK.
	; It encodes null VarBinds, request-id, GETBULK fields when needed, and contextEngineID/contextName.
	; Inputs:
	; - *sess.SNMPSession: session state, security configuration, and transport handle.
	; - *tx.SNMPTransaction: transaction state for one in-flight request.
	; - pduTag.i: SNMP context-specific PDU tag.
	; - Array oidList.s(1): array of dotted OID strings.
	; Outputs: updates *sess.SNMPSession, *tx.SNMPTransaction, Array oidList.s(1) when used as output/in-out parameters.
	; Returns: ASN1Buffer pointer containing a plaintext ScopedPDU, or 0 on encoding/allocation failure.
	Procedure.i SNMP_BuildScopedPDU(*sess.SNMPSession, *tx.SNMPTransaction, pduTag.i, Array oidList.s(1))

		Protected i

		Dim varbinds.i(ArraySize(oidList()))

		; Process each item in sequence.
		For i = 0 To ArraySize(oidList())
			Protected *oidBuf.ASN1Buffer  = EncodeASN1_ObjectIdentifier(oidList(i))
			Protected *nullBuf.ASN1Buffer = EncodeASN1_Null()
			varbinds(i) = EncodeASN1_VarBind(*oidBuf, *nullBuf)

			; Release an ASN.1 buffer after its bytes are no longer needed.
			ASN1_FreeBuffer(*oidBuf)
			ASN1_FreeBuffer(*nullBuf)
		Next

		Protected *vbList.ASN1Buffer = EncodeASN1_VarBindList(varbinds())
		; Process each item in sequence.
		For i = 0 To ArraySize(varbinds())
			; Release an ASN.1 buffer after its bytes are no longer needed.
			ASN1_FreeBuffer(varbinds(i))
		Next

		Protected *reqID.ASN1Buffer      = EncodeASN1_Integer(*tx\requestId)
		Protected *pduContent.ASN1Buffer = ASN1_NewBuffer()
		ASN1_PutBytes(*pduContent, *reqID\data, *reqID\size)

		If pduTag = #PDU_GETBULK

			Protected *nonRepeaters.ASN1Buffer = EncodeASN1_Integer(0)
			Protected *maxRepetitions.ASN1Buffer = EncodeASN1_Integer(*tx\maxRepetitions)

			ASN1_PutBytes(*pduContent, *nonRepeaters\data, *nonRepeaters\size)
			ASN1_PutBytes(*pduContent, *maxRepetitions\data, *maxRepetitions\size)

			ASN1_FreeBuffer(*nonRepeaters)
			ASN1_FreeBuffer(*maxRepetitions)
		Else

			Protected *errStatus.ASN1Buffer = EncodeASN1_Integer(0)
			Protected *errIndex.ASN1Buffer  = EncodeASN1_Integer(0)

			ASN1_PutBytes(*pduContent, *errStatus\data, *errStatus\size)
			ASN1_PutBytes(*pduContent, *errIndex\data, *errIndex\size)

			ASN1_FreeBuffer(*errStatus)
			ASN1_FreeBuffer(*errIndex)
		EndIf

		ASN1_PutBytes(*pduContent, *vbList\data, *vbList\size)

		Protected *pdu.ASN1Buffer = EncodeASN1_ContextPDU(pduTag, *pduContent)
		Protected engineLen.i
		Protected *engineBin = HexStringToBinBuffer(*sess\engineID, @engineLen)

		Protected *ctxEngine.ASN1Buffer = EncodeASN1_OctetString(*engineBin, engineLen)
		Protected *ctxName.ASN1Buffer   = EncodeASN1_OctetString(#Null, 0)

		; Release temporary memory on this path.
		FreeMemory(*engineBin)

		Protected *scopedContent.ASN1Buffer = ASN1_NewBuffer()
		ASN1_PutBytes(*scopedContent, *ctxEngine\data, *ctxEngine\size)
		ASN1_PutBytes(*scopedContent, *ctxName\data,   *ctxName\size)
		ASN1_PutBytes(*scopedContent, *pdu\data,       *pdu\size)

		; Release an ASN.1 buffer after its bytes are no longer needed.
		ASN1_FreeBuffer(*vbList)
		ASN1_FreeBuffer(*reqID)
		ASN1_FreeBuffer(*pduContent)
		ASN1_FreeBuffer(*ctxEngine)
		ASN1_FreeBuffer(*ctxName)
		ASN1_FreeBuffer(*pdu)

		Protected *scopedPDU.ASN1Buffer = EncodeASN1_Sequence(*scopedContent)
		ASN1_FreeBuffer(*scopedContent)

		ProcedureReturn *scopedPDU
	EndProcedure


	;-=== SNMPv3 message construction and security ===
	
	; SNMPv3_BuildMessage: Builds an SNMPv3 noAuthNoPriv or authNoPriv message with plaintext ScopedPDU.
	; It encodes headerData, flags, USM securityParameters, and msgData as a ScopedPDU SEQUENCE.
	; Inputs:
	; - *sess.SNMPSession: session state, security configuration, and transport handle.
	; - *tx.SNMPTransaction: transaction state for one in-flight request.
	; - *scopedPDU.ASN1Buffer: pointer parameter.
	; Outputs: updates *sess.SNMPSession, *tx.SNMPTransaction, *scopedPDU.ASN1Buffer when used as output/in-out parameters.
	; Returns: ASN1Buffer pointer containing the SNMPv3 message, or 0 when scopedPDU is null or authPriv is misrouted.
	Procedure.i SNMPv3_BuildMessage(*sess.SNMPSession, *tx.SNMPTransaction, *scopedPDU.ASN1Buffer)

		If *scopedPDU = 0
			Debug "SNMPv3_BuildMessage: scopedPDU is NULL"
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		If *sess\securityLevel = #SNMP_SEC_LEVEL_AUTHPRIV
			Debug "SNMPv3_BuildMessage: authPriv not supported here"
			ProcedureReturn 0
		EndIf

		Protected flags.a = #SNMPV3_FLAG_REPORTABLE
		If *sess\securityLevel = #SNMP_SEC_LEVEL_AUTHNOPRIV
			flags | #SNMPV3_FLAG_AUTH
		EndIf

		Protected *msgID.ASN1Buffer       = EncodeASN1_Integer(*tx\msgId)
		Protected *msgMax.ASN1Buffer      = EncodeASN1_Integer(#SNMP_UDP_MAX_PACKET_SIZE)
		Protected flagByte$               = Chr(flags)
		Protected *msgFlags.ASN1Buffer    = EncodeASN1_OctetString(@flagByte$, 1)
		Protected *msgSecModel.ASN1Buffer = EncodeASN1_Integer(3)

		Protected *hdrContent.ASN1Buffer = ASN1_NewBuffer()
		ASN1_PutBytes(*hdrContent, *msgID\data,       *msgID\size)
		ASN1_PutBytes(*hdrContent, *msgMax\data,      *msgMax\size)
		ASN1_PutBytes(*hdrContent, *msgFlags\data,    *msgFlags\size)
		ASN1_PutBytes(*hdrContent, *msgSecModel\data, *msgSecModel\size)

		Protected *headerData.ASN1Buffer = EncodeASN1_Sequence(*hdrContent)

		; Release an ASN.1 buffer after its bytes are no longer needed.
		ASN1_FreeBuffer(*hdrContent)
		ASN1_FreeBuffer(*msgID)
		ASN1_FreeBuffer(*msgMax)
		ASN1_FreeBuffer(*msgFlags)
		ASN1_FreeBuffer(*msgSecModel)

		Protected *usmWrapped.ASN1Buffer = USM_BuildSecurityParameters(*sess, #Null)
		Protected *version.ASN1Buffer = EncodeASN1_Integer(#SNMP_VERSION_3)
		
		Protected *msgContent.ASN1Buffer = ASN1_NewBuffer()
		ASN1_PutBytes(*msgContent, *version\data,     *version\size)
		ASN1_PutBytes(*msgContent, *headerData\data,  *headerData\size)
		ASN1_PutBytes(*msgContent, *usmWrapped\data,  *usmWrapped\size)
		ASN1_PutBytes(*msgContent, *scopedPDU\data,   *scopedPDU\size)

		Protected *snmpMsg.ASN1Buffer = EncodeASN1_Sequence(*msgContent)

		ASN1_FreeBuffer(*version)
		ASN1_FreeBuffer(*headerData)
		ASN1_FreeBuffer(*usmWrapped)
		ASN1_FreeBuffer(*msgContent)

		ProcedureReturn *snmpMsg
	EndProcedure
	
	
	; SNMPv3_ApplyAuthNoPriv: Applies SNMPv3 authentication to a plaintext authNoPriv message.
	; It derives the auth key, zeros authParameters, computes HMAC, and injects the truncated digest.
	; Inputs:
	; - *sess.SNMPSession: session state, security configuration, and transport handle.
	; - *msg.ASN1Buffer: ASN.1 message buffer object.
	; Outputs: updates *sess.SNMPSession, *msg.ASN1Buffer when used as output/in-out parameters.
	; Returns: 1 when authParameters is filled with the HMAC; 0 on key derivation, HMAC, or field lookup failure.
	Procedure.i SNMPv3_ApplyAuthNoPriv(*sess.SNMPSession, *msg.ASN1Buffer)

		Protected authAscii$ = ConvertStringToAsciiBin(*sess\authPassword)
		; Reject invalid length or failed-operation states.
		If Len(authAscii$) <= 0
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		Protected engineLen.i
		Protected *engineBin = HexStringToBinBuffer(*sess\engineID, @engineLen)
		If *engineBin = 0
			ProcedureReturn 0
		EndIf

		; Allocate temporary memory owned by this procedure.
		Protected *authKey = AllocateMemory(*sess\authKeyLen)
		If CRYPTO_PasswordToKey(*sess\authProtocol, @authAscii$, Len(authAscii$), *engineBin, engineLen, *authKey) = 0
			; Release temporary memory on this path.
			FreeMemory(*engineBin)
			FreeMemory(*authKey)
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		; Release temporary memory on this path.
		FreeMemory(*engineBin)

		Protected authOff.INTEGER, authLen.INTEGER

		If USM_FindAuthParameters(*msg\data, *msg\size, authOff, authLen) = #False
			FreeMemory(*authKey)
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		If authLen\i <> *sess\authParamLen
			; Release temporary memory on this path.
			FreeMemory(*authKey)
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		; Clear or initialize a raw byte range.
		FillMemory(*msg\data + authOff\i, authLen\i, 0)

		; Allocate temporary memory owned by this procedure.
		Protected *digest = AllocateMemory(*sess\authDigestLen)
		If *digest = 0
			; Release temporary memory on this path.
			FreeMemory(*authKey)
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		If CRYPTO_HMAC(*sess\authProtocol, *authKey, *sess\authKeyLen, *msg\data, *msg\size, *digest, *sess\authDigestLen) = 0
			; Release temporary memory on this path.
			FreeMemory(*authKey)
			FreeMemory(*digest)
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		; Copy raw bytes between buffers.
		CopyMemory(*digest, *msg\data + authOff\i, authLen\i)

		; Release temporary memory on this path.
		FreeMemory(*digest)
		FreeMemory(*authKey)

		; Return success for this operation.
		ProcedureReturn 1
	EndProcedure
	
	
	; SNMPv3_ApplyAuthPriv: Builds a full SNMPv3 authPriv request from a plaintext ScopedPDU.
	; It derives keys, encrypts msgData, builds privacy parameters, signs the final message, and returns it.
	; Inputs:
	; - *sess.SNMPSession: session state, security configuration, and transport handle.
	; - *tx.SNMPTransaction: transaction state for one in-flight request.
	; - *scopedPDU.ASN1Buffer: pointer parameter.
	; Outputs: updates *sess.SNMPSession, *tx.SNMPTransaction, *scopedPDU.ASN1Buffer when used as output/in-out parameters.
	; Returns: ASN1Buffer pointer containing encrypted and authenticated SNMPv3 message; 0 on crypto/encoding failure.
	Procedure.i SNMPv3_ApplyAuthPriv(*sess.SNMPSession, *tx.SNMPTransaction, *scopedPDU.ASN1Buffer)

		Protected authAscii$ = ConvertStringToAsciiBin(*sess\authPassword)
		Protected privAscii$ = ConvertStringToAsciiBin(*sess\privPassword)

		; Reject invalid length or failed-operation states.
		If Len(authAscii$) <= 0 Or Len(privAscii$) <= 0
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		Protected engineLen.i
		Protected *engineBin = HexStringToBinBuffer(*sess\engineID, @engineLen)
		If *engineBin = 0
			ProcedureReturn 0
		EndIf

		If *sess\privProtocol = #SNMP_PRIV_DES
			If EnsureLegacyProviderLoaded() = 0
				Debug "DES requested but legacy provider unavailable"
				; Release temporary memory on this path.
				FreeMemory(*engineBin)
				; Return failure for the current path.
				ProcedureReturn 0
			EndIf
		EndIf

		If *sess\authProtocol = #SNMP_AUTH_MD5
			EnsureLegacyProviderLoaded()
		EndIf

		Protected *authKey
		Protected *privKey

		; Allocate temporary memory owned by this procedure.
		*authKey = AllocateMemory(*sess\authKeyLen)
		; Derive the localized key from password and engineID.
		If CRYPTO_PasswordToKey(*sess\authProtocol, @authAscii$, Len(authAscii$), *engineBin, engineLen, *authKey) = 0
			; Release temporary memory on this path.
			FreeMemory(*engineBin)
			FreeMemory(*authKey)
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		; Allocate temporary memory owned by this procedure.
		*privKey = AllocateMemory(*sess\authKeyLen)
		; Derive the localized key from password and engineID.
		If CRYPTO_PasswordToKey(*sess\authProtocol, @privAscii$, Len(privAscii$), *engineBin, engineLen, *privKey) = 0
			; Release temporary memory on this path.
			FreeMemory(*engineBin)
			FreeMemory(*privKey)
			FreeMemory(*authKey)
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		; Release temporary memory on this path.
		FreeMemory(*engineBin)

		Protected *cipherBuf
		Protected cipherLen.i

		; Allocate temporary memory owned by this procedure.
		Protected *salt = AllocateMemory(8)

		; Choose the protocol or type-specific branch.
		Select *sess\privProtocol

			Case #SNMP_PRIV_AES, #SNMP_PRIV_AES192, #SNMP_PRIV_AES256

				; Allocate temporary memory owned by this procedure.
				Protected *iv = AllocateMemory(*sess\privIVLen)

				CRYPTO_GenerateSalt(*salt)
				; Build the IV required by the selected privacy protocol.
				CRYPTO_BuildAESIV(*sess\engineBoots, *sess\engineTime, *salt, *iv)

				; Allocate temporary memory owned by this procedure.
				Protected *aesKey = AllocateMemory(*sess\privCipherKeyLen)
				If CRYPTO_ExpandKey(*sess\authProtocol, *privKey, *sess\privKeyBaseLen, *sess\privCipherKeyLen, *aesKey) = 0
					Debug "ERROR: ExpandKey failed"
					; Release temporary memory on this path.
					FreeMemory(*privKey)
					FreeMemory(*aesKey)
					; Return failure for the current path.
					ProcedureReturn 0
				EndIf

				; Allocate temporary memory owned by this procedure.
				*cipherBuf = AllocateMemory(*scopedPDU\size)
				; Encrypt the plaintext ScopedPDU.
				cipherLen  = CRYPTO_EncryptAES_CFB(*sess\privProtocol, *scopedPDU\data, *scopedPDU\size, *aesKey, *iv, *cipherBuf)

				; Release temporary memory on this path.
				FreeMemory(*iv)
				FreeMemory(*aesKey)

			Case #SNMP_PRIV_DES

				; Allocate temporary memory owned by this procedure.
				Protected *iv8 = AllocateMemory(8)

				CRYPTO_GenerateDESSalt(*sess\engineBoots, @*sess\desSaltCounter, *salt)

				; Build the IV required by the selected privacy protocol.
				CRYPTO_BuildDESIV(*privKey, *salt, *iv8)

				; Allocate temporary memory owned by this procedure.
				Protected desKey8 = AllocateMemory(8)
				; Copy raw bytes between buffers.
				CopyMemory(*privKey, desKey8, 8)

				Protected padLen = 8 - (*scopedPDU\size % 8)
				If padLen = 8
					padLen = 0
				EndIf

				Protected paddedLen = *scopedPDU\size + padLen
				; Allocate temporary memory owned by this procedure.
				Protected *paddedPlain = AllocateMemory(paddedLen)

				; Copy raw bytes between buffers.
				CopyMemory(*scopedPDU\data, *paddedPlain, *scopedPDU\size)
				If padLen > 0
					; Clear or initialize a raw byte range.
					FillMemory(*paddedPlain + *scopedPDU\size, padLen, 0)
				EndIf

				; Allocate temporary memory owned by this procedure.
				*cipherBuf = AllocateMemory(paddedLen)

				; Encrypt the plaintext ScopedPDU.
				cipherLen = CRYPTO_EncryptDES_CBC(*paddedPlain, paddedLen, desKey8, *iv8, *cipherBuf)

				; Release temporary memory on this path.
				FreeMemory(*paddedPlain)
				FreeMemory(desKey8)

				; Reject invalid length or failed-operation states.
				If cipherLen <= 0
					Debug "ERROR: DES encryption failed (cipherLen=0)"
					; Release temporary memory on this path.
					FreeMemory(*cipherBuf)
					FreeMemory(*privKey)
					; Return failure for the current path.
					ProcedureReturn 0
				EndIf

			Default
				; Release temporary memory on this path.
				FreeMemory(*authKey)
				FreeMemory(*privKey)
				; Return failure for the current path.
				ProcedureReturn 0
		EndSelect

		; Release temporary memory on this path.
		FreeMemory(*privKey)

		Protected *encryptedPDU.ASN1Buffer = EncodeASN1_OctetString(*cipherBuf, cipherLen)
		FreeMemory(*cipherBuf)

		Protected *usmWrapped.ASN1Buffer

		If *sess\privProtocol = #SNMP_PRIV_AES Or *sess\privProtocol = #SNMP_PRIV_AES192 Or *sess\privProtocol = #SNMP_PRIV_AES256 Or *sess\privProtocol = #SNMP_PRIV_DES
			*usmWrapped = USM_BuildSecurityParameters(*sess, *salt)
		Else
			*usmWrapped = USM_BuildSecurityParameters(*sess, #Null)
		EndIf

		Protected *msgID.ASN1Buffer       = EncodeASN1_Integer(*tx\msgId)
		Protected *msgMax.ASN1Buffer      = EncodeASN1_Integer(#SNMP_UDP_MAX_PACKET_SIZE)
		Protected flagByte$               = Chr(#SNMPV3_FLAG_REPORTABLE | #SNMPV3_FLAG_AUTH | #SNMPV3_FLAG_PRIV)
		Protected *msgFlags.ASN1Buffer    = EncodeASN1_OctetString(@flagByte$, 1)
		Protected *msgSecModel.ASN1Buffer = EncodeASN1_Integer(3)

		Protected *hdrContent.ASN1Buffer = ASN1_NewBuffer()
		ASN1_PutBytes(*hdrContent, *msgID\data,       *msgID\size)
		ASN1_PutBytes(*hdrContent, *msgMax\data,      *msgMax\size)
		ASN1_PutBytes(*hdrContent, *msgFlags\data,    *msgFlags\size)
		ASN1_PutBytes(*hdrContent, *msgSecModel\data, *msgSecModel\size)

		; Release an ASN.1 buffer after its bytes are no longer needed.
		ASN1_FreeBuffer(*msgID)
		ASN1_FreeBuffer(*msgMax)
		ASN1_FreeBuffer(*msgFlags)
		ASN1_FreeBuffer(*msgSecModel)

		Protected *headerData.ASN1Buffer = EncodeASN1_Sequence(*hdrContent)
		ASN1_FreeBuffer(*hdrContent)

		Protected *version.ASN1Buffer = EncodeASN1_Integer(#SNMP_VERSION_3)
		Protected *msgContent.ASN1Buffer = ASN1_NewBuffer()

		ASN1_PutBytes(*msgContent, *version\data,     *version\size)
		ASN1_PutBytes(*msgContent, *headerData\data,  *headerData\size)
		ASN1_PutBytes(*msgContent, *usmWrapped\data,  *usmWrapped\size)
		ASN1_PutBytes(*msgContent, *encryptedPDU\data,*encryptedPDU\size)

		ASN1_FreeBuffer(*version)
		ASN1_FreeBuffer(*headerData)
		ASN1_FreeBuffer(*usmWrapped)
		ASN1_FreeBuffer(*encryptedPDU)

		Protected *snmpMsg.ASN1Buffer = EncodeASN1_Sequence(*msgContent)
		ASN1_FreeBuffer(*msgContent)

		Protected authOff.INTEGER, authLen.INTEGER

		If USM_FindAuthParameters(*snmpMsg\data, *snmpMsg\size, authOff, authLen) = #False
			; Release temporary memory on this path.
			FreeMemory(*authKey)
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		If authLen\i <> *sess\authParamLen
			; Release temporary memory on this path.
			FreeMemory(*authKey)
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		; Clear or initialize a raw byte range.
		FillMemory(*snmpMsg\data + authOff\i, authLen\i, 0)

		; Allocate temporary memory owned by this procedure.
		Protected *digest = AllocateMemory(*sess\authDigestLen)
		; Compute the HMAC over the message with authParameters zeroed.
		If CRYPTO_HMAC(*sess\authProtocol, *authKey, *sess\authKeyLen, *snmpMsg\data, *snmpMsg\size, *digest, *sess\authDigestLen) = 0
			; Release temporary memory on this path.
			FreeMemory(*digest)
			FreeMemory(*authKey)
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		; Copy raw bytes between buffers.
		CopyMemory(*digest, *snmpMsg\data + authOff\i, authLen\i)

		; Release temporary memory on this path.
		FreeMemory(*digest)
		FreeMemory(*authKey)

		ProcedureReturn *snmpMsg
	EndProcedure
	
	
	; SNMPv3_BuildRequest: Builds a complete SNMPv3 GET/GETNEXT/GETBULK request for the session security level.
	; It creates the ScopedPDU and selects noAuthNoPriv, authNoPriv, or authPriv processing.
	; Inputs:
	; - *sess.SNMPSession: session state, security configuration, and transport handle.
	; - *tx.SNMPTransaction: transaction state for one in-flight request.
	; - pduType.i: public PDU type selected by the caller.
	; - Array oidList.s(1): array of dotted OID strings.
	; Outputs: updates *sess.SNMPSession, *tx.SNMPTransaction, Array oidList.s(1) when used as output/in-out parameters.
	; Returns: ASN1Buffer pointer containing the complete SNMPv3 request, or 0 on unsupported security level or build failure.
	Procedure.i SNMPv3_BuildRequest(*sess.SNMPSession, *tx.SNMPTransaction, pduType.i, Array oidList.s(1))

		Protected *scopedPDU.ASN1Buffer = SNMP_BuildScopedPDU(*sess, *tx, pduType, oidList())
		If *scopedPDU = 0 : ProcedureReturn 0 : EndIf

		Protected *msg.ASN1Buffer

		; Choose the protocol or type-specific branch.
		Select *sess\securityLevel

			Case #SNMP_SEC_LEVEL_AUTHPRIV
				*msg = SNMPv3_ApplyAuthPriv(*sess, *tx, *scopedPDU)

			Case #SNMP_SEC_LEVEL_AUTHNOPRIV
				*msg = SNMPv3_BuildMessage(*sess, *tx, *scopedPDU)

				; Validate required pointers, handles, and sizes before use.
				If *msg = 0 Or SNMPv3_ApplyAuthNoPriv(*sess, *msg) = 0
					If *msg : ASN1_FreeBuffer(*msg) : EndIf
					; Return failure for the current path.
					ProcedureReturn 0
				EndIf

			Case #SNMP_SEC_LEVEL_NOAUTH
				*msg = SNMPv3_BuildMessage(*sess, *tx, *scopedPDU)

			Default
				; Release an ASN.1 buffer after its bytes are no longer needed.
				ASN1_FreeBuffer(*scopedPDU)
				; Return failure for the current path.
				ProcedureReturn 0
		EndSelect

		; Release an ASN.1 buffer after its bytes are no longer needed.
		ASN1_FreeBuffer(*scopedPDU)

		ProcedureReturn *msg
	EndProcedure
	
	
	; SNMPv3_BuildSetRequest: Builds a complete SNMPv3 SET request from pre-encoded SET VarBinds.
	; It wraps the SET PDU in a ScopedPDU and applies the configured SNMPv3 security level.
	; Inputs:
	; - *sess.SNMPSession: session state, security configuration, and transport handle.
	; - *tx.SNMPTransaction: transaction state for one in-flight request.
	; - Array varbinds.i(1): array of pre-encoded VarBind buffers.
	; Outputs: updates *sess.SNMPSession, *tx.SNMPTransaction, Array varbinds.i(1) when used as output/in-out parameters.
	; Returns: ASN1Buffer pointer containing the complete SNMPv3 SET request, or 0 on missing engineID or build failure.
	Procedure.i SNMPv3_BuildSetRequest(*sess.SNMPSession, *tx.SNMPTransaction, Array varbinds.i(1))

		Protected *vbList.ASN1Buffer 	  = EncodeASN1_VarBindList(varbinds())
		Protected *reqID.ASN1Buffer     = EncodeASN1_Integer(*tx\requestId)
		Protected *errStatus.ASN1Buffer = EncodeASN1_Integer(0)
		Protected *errIndex.ASN1Buffer  = EncodeASN1_Integer(0)

		Protected *pduContent.ASN1Buffer = ASN1_NewBuffer()
		ASN1_PutBytes(*pduContent, *reqID\data,     *reqID\size)
		ASN1_PutBytes(*pduContent, *errStatus\data, *errStatus\size)
		ASN1_PutBytes(*pduContent, *errIndex\data,  *errIndex\size)
		ASN1_PutBytes(*pduContent, *vbList\data,    *vbList\size)

		; Release an ASN.1 buffer after its bytes are no longer needed.
		ASN1_FreeBuffer(*reqID)
		ASN1_FreeBuffer(*errStatus)
		ASN1_FreeBuffer(*errIndex)
		ASN1_FreeBuffer(*vbList)

		Protected *pdu.ASN1Buffer = EncodeASN1_ContextPDU(#PDU_SET, *pduContent)

		ASN1_FreeBuffer(*pduContent)

		If *sess\engineID = ""
			Debug "SNMPv3_BuildSetRequest : engineID is empty"
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		Protected engineLen.i
		Protected *engineBin = HexStringToBinBuffer(*sess\engineID, @engineLen)

		Protected *ctxEngine.ASN1Buffer = EncodeASN1_OctetString(*engineBin, engineLen)
		Protected *ctxName.ASN1Buffer   = EncodeASN1_OctetString(#Null, 0)

		; Release temporary memory on this path.
		FreeMemory(*engineBin)

		Protected *scopedContent.ASN1Buffer = ASN1_NewBuffer()
		ASN1_PutBytes(*scopedContent, *ctxEngine\data, *ctxEngine\size)
		ASN1_PutBytes(*scopedContent, *ctxName\data,   *ctxName\size)
		ASN1_PutBytes(*scopedContent, *pdu\data,       *pdu\size)

		; Release an ASN.1 buffer after its bytes are no longer needed.
		ASN1_FreeBuffer(*ctxEngine)
		ASN1_FreeBuffer(*ctxName)
		ASN1_FreeBuffer(*pdu)

		Protected *scopedPDU.ASN1Buffer = EncodeASN1_Sequence(*scopedContent)

		ASN1_FreeBuffer(*scopedContent)

		Protected *msg.ASN1Buffer

		; Choose the protocol or type-specific branch.
		Select *sess\securityLevel

			Case #SNMP_SEC_LEVEL_AUTHPRIV
				*msg = SNMPv3_ApplyAuthPriv(*sess, *tx, *scopedPDU)

			Case #SNMP_SEC_LEVEL_AUTHNOPRIV
				*msg = SNMPv3_BuildMessage(*sess, *tx, *scopedPDU)

				; Validate required pointers, handles, and sizes before use.
				If *msg = 0 Or SNMPv3_ApplyAuthNoPriv(*sess, *msg) = 0
					If *msg : ASN1_FreeBuffer(*msg) : EndIf
					; Return failure for the current path.
					ProcedureReturn 0
				EndIf

			Case #SNMP_SEC_LEVEL_NOAUTH
				*msg = SNMPv3_BuildMessage(*sess, *tx, *scopedPDU)

			Default
				; Release an ASN.1 buffer after its bytes are no longer needed.
				ASN1_FreeBuffer(*scopedPDU)
				; Return failure for the current path.
				ProcedureReturn 0
		EndSelect

		; Release an ASN.1 buffer after its bytes are no longer needed.
		ASN1_FreeBuffer(*scopedPDU)

		ProcedureReturn *msg
	EndProcedure


	;-=== SNMP v1/v2c message construction ===
	
	; SNMPv2c_BuildRequest: Builds a complete SNMP v1/v2c request message.
	; It encodes version, community, request-id, error or GETBULK fields, VarBindList, PDU, and outer SEQUENCE.
	; Inputs:
	; - *sess.SNMPSession: session state, security configuration, and transport handle.
	; - *tx.SNMPTransaction: transaction state for one in-flight request.
	; - pduTag.i: SNMP context-specific PDU tag.
	; - Array oidList.s(1): array of dotted OID strings.
	; Outputs: updates *sess.SNMPSession, *tx.SNMPTransaction, Array oidList.s(1) when used as output/in-out parameters.
	; Returns: ASN1Buffer pointer containing the complete v1/v2c request; caller must free it with ASN1_FreeBuffer.
	Procedure.i SNMPv2c_BuildRequest(*sess.SNMPSession, *tx.SNMPTransaction, pduTag.i, Array oidList.s(1))

		Protected i
		Protected *version.ASN1Buffer = EncodeASN1_Integer(*sess\version)
		Protected commAscii$ = ConvertStringToAsciiBin(*sess\community)
		Protected *community.ASN1Buffer = EncodeASN1_OctetString(@commAscii$, Len(commAscii$))

		Dim varbinds.i(ArraySize(oidList()))
		; Process each item in sequence.
		For i = 0 To ArraySize(oidList())
			Protected *oidBuf.ASN1Buffer  = EncodeASN1_ObjectIdentifier(oidList(i))
			Protected *nullBuf.ASN1Buffer = EncodeASN1_Null()
			varbinds(i) = EncodeASN1_VarBind(*oidBuf, *nullBuf)
		Next

		Protected *vbList.ASN1Buffer = EncodeASN1_VarBindList(varbinds())
		Protected *reqID.ASN1Buffer  = EncodeASN1_Integer(*tx\requestId)
		Protected *pduContent.ASN1Buffer = ASN1_NewBuffer()

		ASN1_PutBytes(*pduContent, *reqID\data, *reqID\size)

		If pduTag = #PDU_GETBULK
			Protected *nonRepeaters.ASN1Buffer = EncodeASN1_Integer(0)
			Protected *maxRep.ASN1Buffer = EncodeASN1_Integer(*tx\maxRepetitions)
			ASN1_PutBytes(*pduContent, *nonRepeaters\data, *nonRepeaters\size)
			ASN1_PutBytes(*pduContent, *maxRep\data, *maxRep\size)
		Else
			Protected *errStatus.ASN1Buffer = EncodeASN1_Integer(0)
			Protected *errIndex.ASN1Buffer  = EncodeASN1_Integer(0)
			ASN1_PutBytes(*pduContent, *errStatus\data, *errStatus\size)
			ASN1_PutBytes(*pduContent, *errIndex\data, *errIndex\size)
		EndIf

		ASN1_PutBytes(*pduContent, *vbList\data, *vbList\size)

		Protected *pdu.ASN1Buffer = EncodeASN1_ContextPDU(pduTag, *pduContent)

		Protected *msgContent.ASN1Buffer = ASN1_NewBuffer()
		ASN1_PutBytes(*msgContent, *version\data, *version\size)
		ASN1_PutBytes(*msgContent, *community\data, *community\size)
		ASN1_PutBytes(*msgContent, *pdu\data, *pdu\size)

		Protected *final.ASN1Buffer = EncodeASN1_Sequence(*msgContent)

		; Release an ASN.1 buffer after its bytes are no longer needed.
		ASN1_FreeBuffer(*version)
		ASN1_FreeBuffer(*community)
		ASN1_FreeBuffer(*vbList)
		ASN1_FreeBuffer(*reqID)
		ASN1_FreeBuffer(*pduContent)
		ASN1_FreeBuffer(*pdu)
		ASN1_FreeBuffer(*msgContent)

		ProcedureReturn *final

	EndProcedure


	;-=== Transport, sessions, and transactions ===
	
	; SNMP_BuildRequest: Selects the correct wire encoder for the session version and builds the request.
	; SNMPv3 uses discovered engineID and USM; v1/v2c uses community-based encoding.
	; Inputs:
	; - *sess.SNMPSession: session state, security configuration, and transport handle.
	; - *tx.SNMPTransaction: transaction state for one in-flight request.
	; - pduTag.i: SNMP context-specific PDU tag.
	; - Array oidList.s(1): array of dotted OID strings.
	; Outputs: updates *sess.SNMPSession, *tx.SNMPTransaction, Array oidList.s(1) when used as output/in-out parameters.
	; Returns: ASN1Buffer pointer containing the encoded request, or 0 for unsupported version or missing SNMPv3 engineID.
	Procedure.i SNMP_BuildRequest(*sess.SNMPSession, *tx.SNMPTransaction, pduTag.i, Array oidList.s(1))

		Protected *msg.ASN1Buffer

		; Choose the protocol or type-specific branch.
		Select *sess\version

			Case #SNMP_VERSION_3
				If *sess\engineID = ""
					Debug "SNMP_BuildRequest: engineID not set"
					; Return failure for the current path.
					ProcedureReturn 0
				EndIf

				*msg = SNMPv3_BuildRequest(*sess, *tx, pduTag, oidList())

			Case #SNMP_VERSION_1, #SNMP_VERSION_2C
				*msg = SNMPv2c_BuildRequest(*sess, *tx, pduTag, oidList())

			Default
				Debug "SNMP_BuildRequest: unsupported SNMP version"
				ProcedureReturn 0
		EndSelect

		ProcedureReturn *msg
	EndProcedure


	;-=== SNMPv3 message construction and security ===
	
	; SNMPv3_DecryptAuthPrivResponse: Authenticates and decrypts an SNMPv3 authPriv response into plaintext ScopedPDU.
	; It parses USM, syncs engine time, verifies HMAC, derives keys, rebuilds IV, and decrypts encryptedPDU.
	; Inputs:
	; - *sess.SNMPSession: session state, security configuration, and transport handle.
	; - *msg: pointer to an encoded SNMP message.
	; - msgLen.i: number of valid bytes in *msg.
	; - *scopedLenOut.INTEGER: output plaintext ScopedPDU length.
	; Outputs: updates *sess.SNMPSession, *msg, *scopedLenOut.INTEGER when used as output/in-out parameters.
	; Returns: allocated plaintext ScopedPDU pointer and *scopedLenOut set; 0 on authentication/decryption failure.
	Procedure.i SNMPv3_DecryptAuthPrivResponse(*sess.SNMPSession, *msg, msgLen.i, *scopedLenOut.INTEGER)

		Protected usm.USM_ParsedSecurityParameters

		If USM_ParseSecurityParametersSafe(*msg, msgLen, @usm) = #False
			Debug "SNMPv3_DecryptAuthPrivResponse : invalid USM securityParameters"
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		Protected respBoots.l   = usm\engineBoots
		Protected respTime.l    = usm\engineTime
		Protected respEngineID$ = usm\engineID

		*sess\engineBoots = respBoots
		*sess\engineTime  = respTime
		If respEngineID$ <> ""
			*sess\engineID = respEngineID$
		EndIf


		Protected *salt = 0
		If *sess\privProtocol = #SNMP_PRIV_AES Or *sess\privProtocol = #SNMP_PRIV_DES Or *sess\privProtocol = #SNMP_PRIV_AES192 Or *sess\privProtocol = #SNMP_PRIV_AES256
			; Allocate temporary memory owned by this procedure.
			*salt = AllocateMemory(8)
		EndIf

		If *salt
			If usm\privParametersLen <> 8
				; Release temporary memory on this path.
				FreeMemory(*salt)
				Debug "SNMPv3_DecryptAuthPrivResponse : invalid privParameters length"
				; Return failure for the current path.
				ProcedureReturn 0
			EndIf

			; Copy raw bytes between buffers.
			CopyMemory(*msg + usm\privParametersOffset, *salt, 8)
		EndIf

		Protected msgDataOff.INTEGER
		Protected msgDataTag.i = USM_ExtractMsgDataTag(*msg, msgLen, @msgDataOff)

		If msgDataTag < 0
			If *salt : FreeMemory(*salt) : EndIf
			Debug "SNMPv3_DecryptAuthPrivResponse : invalid msgData tag"
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		Protected cipherLen.INTEGER
		Protected *cipher

		; Choose the protocol or type-specific branch.
		Select msgDataTag

			Case #ASN_OCTETSTRING

				*cipher = USM_GetEncryptedPDUValuePtr(*msg, msgLen, @cipherLen)
				; Validate required pointers, handles, and sizes before use.
				If *cipher = 0 Or cipherLen\i <= 0
					If *salt : FreeMemory(*salt) : EndIf
					Debug "SNMPv3_DecryptAuthPrivResponse : encryptedPDU invalid"
					; Return failure for the current path.
					ProcedureReturn 0
				EndIf

			Case #ASN_SEQUENCE

				Debug "SNMPv3_DecryptAuthPrivResponse : plaintext msgData"


				Protected off.INTEGER
				off\i = msgDataOff\i

				ASN1_ReadTag(*msg, off)
				Protected lenStart = off\i
				ASN1_ReadLength(*msg, off)

				Protected valueLen = ASN1_LastLengthValue()
				Protected lenFieldSize = off\i - lenStart

				*scopedLenOut\i = 1 + lenFieldSize + valueLen

				If *salt : FreeMemory(*salt) : EndIf

				ProcedureReturn *msg + msgDataOff\i

			Default
				If *salt : FreeMemory(*salt) : EndIf
				Debug "SNMPv3_DecryptAuthPrivResponse : unsupported msgData tag"
				ProcedureReturn 0
		EndSelect

		Protected engineLen.i
		Protected *engineBin = HexStringToBinBuffer(*sess\engineID, @engineLen)
		If *engineBin = 0
			If *salt : FreeMemory(*salt) : EndIf
			Debug "SNMPv3_DecryptAuthPrivResponse : *engineBin = 0"
			ProcedureReturn 0
		EndIf

		Protected privAscii$ = ConvertStringToAsciiBin(*sess\privPassword)
		; Reject invalid length or failed-operation states.
		If Len(privAscii$) <= 0
			; Release temporary memory on this path.
			FreeMemory(*engineBin)
			If *salt : FreeMemory(*salt) : EndIf
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		; Allocate temporary memory owned by this procedure.
		Protected *privKey = AllocateMemory(*sess\authKeyLen)
		If *privKey = 0
			; Release temporary memory on this path.
			FreeMemory(*engineBin)
			If *salt : FreeMemory(*salt) : EndIf
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		; Derive the localized key from password and engineID.
		If CRYPTO_PasswordToKey(*sess\authProtocol, @privAscii$, Len(privAscii$), *engineBin, engineLen, *privKey) = 0
			; Release temporary memory on this path.
			FreeMemory(*engineBin)
			FreeMemory(*privKey)
			If *salt : FreeMemory(*salt) : EndIf
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		; Allocate temporary memory owned by this procedure.
		Protected *msgCopy = AllocateMemory(msgLen)
		If *msgCopy = 0
			; Release temporary memory on this path.
			FreeMemory(*engineBin)
			FreeMemory(*privKey)
			If *salt : FreeMemory(*salt) : EndIf
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf
		; Copy raw bytes between buffers.
		CopyMemory(*msg, *msgCopy, msgLen)

		If usm\authParametersLen <> *sess\authParamLen
			; Release temporary memory on this path.
			FreeMemory(*engineBin)
			FreeMemory(*msgCopy)
			FreeMemory(*privKey)
			If *salt : FreeMemory(*salt) : EndIf
			Debug "SNMPv3_DecryptAuthPrivResponse : invalid authParameters length"
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		; Clear or initialize a raw byte range.
		FillMemory(*msgCopy + usm\authParametersOffset, usm\authParametersLen, 0)

		Protected authAscii$ = ConvertStringToAsciiBin(*sess\authPassword)
		; Reject invalid length or failed-operation states.
		If Len(authAscii$) <= 0
			; Release temporary memory on this path.
			FreeMemory(*engineBin)
			FreeMemory(*msgCopy)
			FreeMemory(*privKey)
			If *salt : FreeMemory(*salt) : EndIf
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		; Allocate temporary memory owned by this procedure.
		Protected *authKey = AllocateMemory(*sess\authKeyLen)
		If *authKey = 0
			; Release temporary memory on this path.
			FreeMemory(*engineBin)
			FreeMemory(*msgCopy)
			FreeMemory(*privKey)
			If *salt : FreeMemory(*salt) : EndIf
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		; Derive the localized key from password and engineID.
		If CRYPTO_PasswordToKey(*sess\authProtocol, @authAscii$, Len(authAscii$), *engineBin, engineLen, *authKey) = 0
			; Release temporary memory on this path.
			FreeMemory(*authKey)
			FreeMemory(*msgCopy)
			FreeMemory(*privKey)
			If *salt : FreeMemory(*salt) : EndIf
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		; Release temporary memory on this path.
		FreeMemory(*engineBin)

		; Allocate temporary memory owned by this procedure.
		Protected *digest = AllocateMemory(*sess\authDigestLen)
		If *digest = 0
			; Release temporary memory on this path.
			FreeMemory(*authKey)
			FreeMemory(*msgCopy)
			FreeMemory(*privKey)
			If *salt : FreeMemory(*salt) : EndIf
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		; Compute the HMAC over the message with authParameters zeroed.
		If CRYPTO_HMAC(*sess\authProtocol, *authKey, *sess\authKeyLen, *msgCopy, msgLen, *digest, *sess\authDigestLen) = 0
			; Release temporary memory on this path.
			FreeMemory(*digest)
			FreeMemory(*authKey)
			FreeMemory(*msgCopy)
			FreeMemory(*privKey)
			If *salt : FreeMemory(*salt) : EndIf
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		Protected *recvHmac = *msg + usm\authParametersOffset

		; Compare the recomputed HMAC with the received digest.
		If CompareMemory(*digest, *recvHmac, *sess\authParamLen) = 0

			; Release temporary memory on this path.
			FreeMemory(*digest)
			FreeMemory(*authKey)
			FreeMemory(*msgCopy)
			FreeMemory(*privKey)
			If *salt : FreeMemory(*salt) : EndIf
			; Compare the recomputed HMAC with the received digest.
			Debug "SNMPv3_DecryptAuthPrivResponse : CompareMemory(*digest, *recvHmac, 12) = 0"
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		; Release temporary memory on this path.
		FreeMemory(*msgCopy)
		FreeMemory(*digest)
		FreeMemory(*authKey)

		; Allocate temporary memory owned by this procedure.
		Protected *iv    = AllocateMemory(*sess\privIVLen)
		Protected *plain = AllocateMemory(cipherLen\i)
		Protected plainLen.i

		; Validate required pointers, handles, and sizes before use.
		If *iv = 0 Or *plain = 0
			; Release temporary memory on this path.
			FreeMemory(*plain)
			FreeMemory(*iv)
			FreeMemory(*privKey)
			If *salt : FreeMemory(*salt) : EndIf
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		; Choose the protocol or type-specific branch.
		Select *sess\privProtocol

			Case #SNMP_PRIV_AES, #SNMP_PRIV_AES192, #SNMP_PRIV_AES256

				; Build the IV required by the selected privacy protocol.
				CRYPTO_BuildAESIV(respBoots, respTime, *salt, *iv)

				; Allocate temporary memory owned by this procedure.
				Protected *aesKey = AllocateMemory(*sess\privCipherKeyLen)
				If *aesKey = 0
					If *salt : FreeMemory(*salt) : EndIf
					; Release temporary memory on this path.
					FreeMemory(*plain)
					FreeMemory(*iv)
					FreeMemory(*privKey)
					; Return failure for the current path.
					ProcedureReturn 0
				EndIf

				If CRYPTO_ExpandKey(*sess\authProtocol, *privKey, *sess\authKeyLen, *sess\privCipherKeyLen, *aesKey) = 0
					Debug "ERROR: ExpandKey failed"
					; Release temporary memory on this path.
					FreeMemory(*aesKey)
					FreeMemory(*plain)
					FreeMemory(*iv)
					FreeMemory(*privKey)
					; Return failure for the current path.
					ProcedureReturn 0
				EndIf

				; Decrypt encryptedPDU into a plaintext ScopedPDU.
				plainLen = CRYPTO_DecryptAES_CFB(*sess\privProtocol, *cipher, cipherLen\i, *aesKey, *iv, *plain)

				; Release temporary memory on this path.
				FreeMemory(*aesKey)

			Case #SNMP_PRIV_DES

				; Build the IV required by the selected privacy protocol.
				CRYPTO_BuildDESIV(*privKey, *salt, *iv)

				; Allocate temporary memory owned by this procedure.
				Protected desKey8 = AllocateMemory(8)
				; Copy raw bytes between buffers.
				CopyMemory(*privKey, desKey8, 8)

				; Decrypt encryptedPDU into a plaintext ScopedPDU.
				plainLen = CRYPTO_DecryptDES_CBC(*cipher, cipherLen\i, desKey8, *iv, *plain)
				; Release temporary memory on this path.
				FreeMemory(desKey8)

			Default
				FreeMemory(*plain)
				FreeMemory(*iv)
				FreeMemory(*privKey)
				If *salt : FreeMemory(*salt) : EndIf
				Debug "SNMPv3_DecryptAuthPrivResponse : unsupported privProtocol"
				; Return failure for the current path.
				ProcedureReturn 0

		EndSelect

		; Reject invalid length or failed-operation states.
		If plainLen <= 0
			; Release temporary memory on this path.
			FreeMemory(*plain)
			FreeMemory(*iv)
			FreeMemory(*privKey)
			If *salt : FreeMemory(*salt) : EndIf
			Debug "SNMPv3_DecryptAuthPrivResponse : plainLen <= 0"
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		; Release temporary memory on this path.
		FreeMemory(*privKey)
		FreeMemory(*iv)
		If *salt : FreeMemory(*salt) : EndIf

		*scopedLenOut\i = plainLen

		ProcedureReturn *plain
	EndProcedure
	
	
	; SNMPv3_VerifyAuthNoPriv: Verifies the HMAC of an SNMPv3 authNoPriv response.
	; It copies the packet, zeros authParameters in the copy, recomputes HMAC, and compares digests.
	; Inputs:
	; - *sess.SNMPSession: session state, security configuration, and transport handle.
	; - *buf: pointer to the memory buffer being parsed or written.
	; - bufLen.i: number of valid bytes in *buf.
	; Outputs: updates *sess.SNMPSession, *buf when used as output/in-out parameters.
	; Returns: 1 when the received HMAC matches; 0 on parse, key derivation, HMAC, or comparison failure.
	Procedure.i SNMPv3_VerifyAuthNoPriv(*sess.SNMPSession, *buf, bufLen.i)

		; Allocate temporary memory owned by this procedure.
		Protected *msgCopy = AllocateMemory(bufLen)
		If *msgCopy = 0
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf
		; Copy raw bytes between buffers.
		CopyMemory(*buf, *msgCopy, bufLen)

		Protected authOff.INTEGER, authLen.INTEGER

		If USM_FindAuthParameters(*msgCopy, bufLen, authOff, authLen) = #False
			; Release temporary memory on this path.
			FreeMemory(*msgCopy)
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		If authLen\i <> *sess\authParamLen
			; Release temporary memory on this path.
			FreeMemory(*msgCopy)
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		; Clear or initialize a raw byte range.
		FillMemory(*msgCopy + authOff\i, authLen\i, 0)

		Protected authAscii$ = ConvertStringToAsciiBin(*sess\authPassword)
		; Reject invalid length or failed-operation states.
		If Len(authAscii$) <= 0
			; Release temporary memory on this path.
			FreeMemory(*msgCopy)
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		Protected engineLen.i
		Protected *engineBin = HexStringToBinBuffer(*sess\engineID, @engineLen)
		If *engineBin = 0
			; Release temporary memory on this path.
			FreeMemory(*msgCopy)
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		; Allocate temporary memory owned by this procedure.
		Protected *authKey = AllocateMemory(*sess\authKeyLen)
		If CRYPTO_PasswordToKey(*sess\authProtocol, @authAscii$, Len(authAscii$), *engineBin, engineLen, *authKey) = 0
			; Release temporary memory on this path.
			FreeMemory(*engineBin)
			FreeMemory(*authKey)
			FreeMemory(*msgCopy)
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		; Release temporary memory on this path.
		FreeMemory(*engineBin)

		; Allocate temporary memory owned by this procedure.
		Protected *digest = AllocateMemory(*sess\authDigestLen)
		If CRYPTO_HMAC(*sess\authProtocol, *authKey, *sess\authKeyLen, *msgCopy, bufLen, *digest, *sess\authDigestLen) = 0
			; Release temporary memory on this path.
			FreeMemory(*digest)
			FreeMemory(*authKey)
			FreeMemory(*msgCopy)
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		Protected recvAuthOff.INTEGER, recvAuthLen.INTEGER

		If USM_FindAuthParameters(*buf, bufLen, recvAuthOff, recvAuthLen) = #False
			; Release temporary memory on this path.
			FreeMemory(*digest)
			FreeMemory(*authKey)
			FreeMemory(*msgCopy)
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		If recvAuthLen\i <> *sess\authParamLen
			; Release temporary memory on this path.
			FreeMemory(*digest)
			FreeMemory(*authKey)
			FreeMemory(*msgCopy)
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		Protected *recvHmac = *buf + recvAuthOff\i

		If CompareMemory(*digest, *recvHmac, *sess\authParamLen) = 0
			; Release temporary memory on this path.
			FreeMemory(*digest)
			FreeMemory(*authKey)
			FreeMemory(*msgCopy)
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		; Release temporary memory on this path.
		FreeMemory(*digest)
		FreeMemory(*authKey)
		FreeMemory(*msgCopy)

		; Return success for this operation.
		ProcedureReturn 1
	EndProcedure


	;-=== SNMP helpers and public utilities ===
	
	; SNMP_DecodeCommunityResponse: Validates and decodes an SNMP v1/v2c GetResponse for the current session.
	; It checks version, matching printable community, response PDU tag, and parses the VarBindList.
	; Inputs:
	; - *sess.SNMPSession: session state, security configuration, and transport handle.
	; - *buf: pointer to the memory buffer being parsed or written.
	; - bufLen.i: number of valid bytes in *buf.
	; - *resp.SNMP_Response: output response structure populated with decoded values.
	; Outputs: updates *sess.SNMPSession, *buf, *resp.SNMP_Response when used as output/in-out parameters.
	; Returns: 1 when the response is valid and decoded into *resp; 0 on version/community/PDU/VarBind error.
	Procedure.i SNMP_DecodeCommunityResponse(*sess.SNMPSession, *buf, bufLen.i, *resp.SNMP_Response)
		Protected off.INTEGER, tag.INTEGER, length.INTEGER, value.INTEGER
		Protected i

		; Validate required pointers, handles, and sizes before use.
		If *sess = 0 Or *buf = 0 Or bufLen <= 0 Or *resp = 0 : ProcedureReturn 0 : EndIf
		off\i = 0
		If ASN1_ExpectTagSafe(*buf, bufLen, off, #ASN_SEQUENCE) = #False 							: Debug "SNMPv2c: Not a SEQUENCE" 				: ProcedureReturn 0 : EndIf
		If ASN1_ReadLengthSafe(*buf, bufLen, off, length) = #False 									: Debug "SNMPv2c: Invalid message length" 	: ProcedureReturn 0 : EndIf
		If ASN1_ExpectTagSafe(*buf, bufLen, off, #ASN_INTEGER) = #False 							: Debug "SNMPv2c: Missing version" 				: ProcedureReturn 0 : EndIf
		If ASN1_ReadIntegerSafe(*buf, bufLen, off, value) = #False 									: Debug "SNMPv2c: Invalid version" 				: ProcedureReturn 0 : EndIf
		If value\i <> #SNMP_VERSION_1 And value\i <> #SNMP_VERSION_2C 								: Debug "SNMPv2c: Invalid version" 				: ProcedureReturn 0 : EndIf
		If ASN1_ReadTagSafe(*buf, bufLen, off, tag) = #False Or tag\i <> #ASN_OCTETSTRING 	: Debug "SNMPv2c: Missing community" 			: ProcedureReturn 0 : EndIf
		If ASN1_ReadLengthSafe(*buf, bufLen, off, length) = #False 									: Debug "SNMPv2c: Invalid community length" 	: ProcedureReturn 0 : EndIf

		Protected commLen.i = length\i
		Protected community.s = PeekS(*buf + off\i, commLen, #PB_Ascii)
		off\i + commLen
		If off\i > bufLen : ProcedureReturn 0 : EndIf

		If community <> *sess\community 																		: Debug "SNMPv2c: community mismatch" 			: ProcedureReturn 0 : EndIf
		; Process each item in sequence.
		For i = 1 To Len(community)
			If Asc(Mid(community, i, 1)) < 32 																: Debug "SNMPv2c: non printable character in community" : ProcedureReturn 0 : EndIf
		Next
		If ASN1_ReadTagSafe(*buf, bufLen, off, tag) = #False Or tag\i <> #PDU_RESPONSE 		: Debug "SNMPv2c: Not a GetResponse-PDU" : ProcedureReturn 0 : EndIf
		If ASN1_ReadLengthSafe(*buf, bufLen, off, length) = #False 									: Debug "SNMPv2c: Invalid PDU length" : ProcedureReturn 0 : EndIf

		Protected pduLen.i = length\i
		Protected *pdu = *buf + off\i
		; Reject invalid length or failed-operation states.
		If pduLen <= 0 Or off\i + pduLen > bufLen : ProcedureReturn 0 : EndIf

		ProcedureReturn SNMP_ParseVarBindList(*pdu, pduLen, *resp)
	EndProcedure
	
	
	; SNMP_ParseVarBindList: Parses a response PDU body into error fields and decoded VarBind values.
	; It validates VarBind boundaries, decodes OIDs, formats values by ASN.1 tag, and applies MIB conventions.
	; Inputs:
	; - *pdu: pointer to PDU content after tag and length.
	; - pduLen.i: PDU content length.
	; - *resp.SNMP_Response: output response structure populated with decoded values.
	; Outputs: updates *pdu, *resp.SNMP_Response when used as output/in-out parameters.
	; Returns: 1 when all VarBinds are decoded into *resp; 0 on malformed PDU or unsupported structure.
	Procedure.i SNMP_ParseVarBindList(*pdu, pduLen.i, *resp.SNMP_Response)

		Protected off.INTEGER, tag.INTEGER, length.INTEGER, valueInt.INTEGER
		Protected requestID.i
		Protected errorStatus.i
		Protected errorIndex.i
		Protected vbListEnd.i
		Protected vbEnd.i
		Protected count.i = -1
		Protected oidLen.i
		Protected *oidPtr
		Protected oid.s
		Protected valueTag.i
		Protected valLen.i
		Protected *valPtr

		; Validate required pointers, handles, and sizes before use.
		If *pdu = 0 Or pduLen <= 0 Or *resp = 0
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		off\i = 0

		If ASN1_ReadTagSafe(*pdu, pduLen, off, tag) = #False Or tag\i <> #ASN_INTEGER : ProcedureReturn 0 : EndIf
		If ASN1_ReadIntegerSafe(*pdu, pduLen, off, valueInt) = #False 						: ProcedureReturn 0 : EndIf

		requestID = valueInt\i

		If ASN1_ReadTagSafe(*pdu, pduLen, off, tag) = #False Or tag\i <> #ASN_INTEGER : ProcedureReturn 0 : EndIf
		If ASN1_ReadIntegerSafe(*pdu, pduLen, off, valueInt) = #False						: ProcedureReturn 0 : EndIf

		errorStatus = valueInt\i

		If ASN1_ReadTagSafe(*pdu, pduLen, off, tag) = #False Or tag\i <> #ASN_INTEGER : ProcedureReturn 0 : EndIf
		If ASN1_ReadIntegerSafe(*pdu, pduLen, off, valueInt) = #False						: ProcedureReturn 0 : EndIf

		errorIndex = valueInt\i

		*resp\errorStatus = errorStatus
		*resp\errorIndex  = errorIndex

		If ASN1_ReadTagSafe(*pdu, pduLen, off, tag) = #False Or tag\i <> #ASN_SEQUENCE
			Debug "ERROR: VarBindList missing"
			ProcedureReturn 0
		EndIf

		If ASN1_ReadLengthSafe(*pdu, pduLen, off, length) = #False
			Debug "ERROR: invalid VarBindList length"
			ProcedureReturn 0
		EndIf

		vbListEnd = off\i + length\i

		If vbListEnd > pduLen
			Debug "ERROR: VarBindList exceeds PDU length"
			ProcedureReturn 0
		EndIf

		; Continue until the parser or state reaches its stop condition.
		While off\i < vbListEnd

			If ASN1_ReadTagSafe(*pdu, pduLen, off, tag) = #False Or tag\i <> #ASN_SEQUENCE
				Debug "ERROR: VarBind SEQUENCE expected"
				; Return failure for the current path.
				ProcedureReturn 0
			EndIf

			If ASN1_ReadLengthSafe(*pdu, pduLen, off, length) = #False
				Debug "ERROR: invalid VarBind length"
				ProcedureReturn 0
			EndIf

			vbEnd = off\i + length\i

			If vbEnd > vbListEnd Or vbEnd > pduLen
				Debug "ERROR: VarBind exceeds VarBindList length"
				ProcedureReturn 0
			EndIf

			count + 1
			; Resize the response array for another value.
			ReDim *resp\values(count)


			If ASN1_ReadTagSafe(*pdu, pduLen, off, tag) = #False Or tag\i <> #ASN_OID
				Debug "ERROR: OID expected"
				; Return failure for the current path.
				ProcedureReturn 0
			EndIf

			If ASN1_ReadLengthSafe(*pdu, pduLen, off, length) = #False
				Debug "ERROR: invalid OID length"
				ProcedureReturn 0
			EndIf

			oidLen = length\i

			; Reject invalid length or failed-operation states.
			If oidLen <= 0 Or off\i + oidLen > vbEnd
				Debug "ERROR: OID exceeds VarBind length"
				; Return failure for the current path.
				ProcedureReturn 0
			EndIf

			*oidPtr = *pdu + off\i
			off\i + oidLen

			; Convert raw OID bytes to dotted text.
			oid = DecodeOID(*oidPtr, oidLen)
			*resp\values(count)\oid = oid

			If ASN1_ReadTagSafe(*pdu, pduLen, off, tag) = #False
				Debug "ERROR: value tag expected"
				; Return failure for the current path.
				ProcedureReturn 0
			EndIf

			valueTag = tag\i

			If ASN1_ReadLengthSafe(*pdu, pduLen, off, length) = #False
				Debug "ERROR: invalid value length"
				ProcedureReturn 0
			EndIf

			valLen = length\i

			If valLen < 0 Or off\i + valLen > vbEnd
				Debug "ERROR: value exceeds VarBind length"
				ProcedureReturn 0
			EndIf

			*valPtr = *pdu + off\i
			off\i + valLen

			*resp\values(count)\asnType = valueTag

			; Choose the protocol or type-specific branch.
			Select valueTag

				Case #ASN_NULL
					*resp\values(count)\value = ""

				Case #ASN_INTEGER
					*resp\values(count)\value = Str(ASN1_ReadUnsigned(*valPtr, valLen))

				Case #ASN_OCTETSTRING

					If MIB_KnowsOID(oid)

						Protected *n.MIB_Node = MIB_GetNodeByOID(oid)

						If *n\textualConvention <> "" And FindMapElement(g_MIB_TextualConventions(), *n\textualConvention)
							Protected formatter.MIB_TC_Formatter_Proto = g_MIB_TextualConventions()\formatter
							*resp\values(count)\value = formatter(*valPtr, valLen)
						Else
							*resp\values(count)\value = FormatOctetString(*valPtr, valLen)
						EndIf
; 						Debug "MIB_KnowsOID : known oid - " + oid

					Else
; 						Debug "MIB_KnowsOID : unknown oid - " + oid
						*resp\values(count)\value = FormatOctetString(*valPtr, valLen)
					EndIf

				Case #ASN_OID
					; Convert raw OID bytes to dotted text.
					*resp\values(count)\value = DecodeOID(*valPtr, valLen)

				Case #ASN_IPADDRESS
					*resp\values(count)\value = ASN1_ReadIPv4(*valPtr, valLen)

				Case #ASN_COUNTER32
					*resp\values(count)\value = Str(ASN1_ReadUnsigned(*valPtr, valLen))

				Case #ASN_GAUGE32
					*resp\values(count)\value = Str(ASN1_ReadUnsigned(*valPtr, valLen))

				Case #ASN_TIMETICKS
					*resp\values(count)\value = FormatTimeTicks(ASN1_ReadUnsigned(*valPtr, valLen))

				Case #ASN_COUNTER64
					*resp\values(count)\value = Str(ASN1_ReadUnsigned(*valPtr, valLen))

				Case #ASN_OPAQUE
					*resp\values(count)\value = ASN1_ReadOpaqueHex(*valPtr, valLen)

				Default
					*resp\values(count)\value = "Value (tag $" + Hex(valueTag) + ", " + Str(valLen) + " bytes)"

			EndSelect

			off\i = vbEnd

		Wend

		If off\i <> vbListEnd
			Debug "ERROR: VarBindList parse ended at invalid offset"
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		; Return success for this operation.
		ProcedureReturn 1

	EndProcedure


	;-=== Transport, sessions, and transactions ===
	
	; SNMP_OpenUDPIfNeeded: Opens the UDP connection for a session if it is not already open.
	; It validates the session and target host, then stores the OpenNetworkConnection handle.
	; Inputs:
	; - *sess.SNMPSession: session state, security configuration, and transport handle.
	; Outputs: updates *sess.SNMPSession when used as output/in-out parameters.
	; Returns: 1 when the session already has or successfully opens a UDP socket; 0 on invalid session/target or open failure.
	Procedure.i SNMP_OpenUDPIfNeeded(*sess.SNMPSession)

		If *sess = 0
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		If *sess\udpsocket <> 0
			; Return success for this operation.
			ProcedureReturn 1
		EndIf

		If *sess\host = ""
			Debug "SNMP_OpenUDPIfNeeded: target not set"
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		*sess\udpsocket = OpenNetworkConnection( *sess\host, *sess\port, #PB_Network_UDP)
		If *sess\udpsocket = 0
			Debug "SNMP_OpenUDPIfNeeded: OpenNetworkConnection failed"
			ProcedureReturn 0
		EndIf

		; Return success for this operation.
		ProcedureReturn 1
	EndProcedure


	; SNMP_SendUDP: Sends an encoded ASN1Buffer through a UDP connection and verifies a full write.
	; It returns the byte count only when SendNetworkData writes exactly the message size.
	; Inputs:
	; - connectionID.i: input value.
	; - *msg.ASN1Buffer: ASN.1 message buffer object.
	; Outputs: updates *msg.ASN1Buffer when used as output/in-out parameters.
	; Returns: exact number of bytes sent when the whole buffer is written; 0 on invalid input or partial send.
	Procedure.i SNMP_SendUDP(connectionID.i, *msg.ASN1Buffer)

		; Validate required pointers, handles, and sizes before use.
		If connectionID = 0 Or *msg = 0
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		; Validate required pointers, handles, and sizes before use.
		If *msg\data = 0 Or *msg\size <= 0
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		Protected sent = SendNetworkData(connectionID, *msg\data, *msg\size)
		If sent <> *msg\size
			ProcedureReturn 0
		EndIf

		ProcedureReturn sent
	EndProcedure
	
	
	; SNMP_SendRequest: Sends a prepared request through the UDP socket stored in the session.
	; It validates the socket and message buffer and requires SendNetworkData to write the full message.
	; Inputs:
	; - *sess.SNMPSession: session state, security configuration, and transport handle.
	; - *msg.ASN1Buffer: ASN.1 message buffer object.
	; Outputs: updates *sess.SNMPSession, *msg.ASN1Buffer when used as output/in-out parameters.
	; Returns: exact number of bytes sent when the whole request is written; 0 on invalid socket/message or partial send.
	Procedure.i SNMP_SendRequest(*sess.SNMPSession, *msg.ASN1Buffer)

		If *sess\udpsocket = 0
			Debug "SNMP_SendRequest: invalid UDP socket"
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		; Validate required pointers, handles, and sizes before use.
		If *msg = 0 Or *msg\data = 0 Or *msg\size <= 0
			Debug "SNMP_SendRequest: invalid message"
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		Protected sent = SendNetworkData(*sess\udpsocket, *msg\data, *msg\size)

		If sent <> *msg\size
			Debug "SNMP_SendRequest: SendNetworkData failed"
			ProcedureReturn 0
		EndIf

		ProcedureReturn sent
	EndProcedure
	
	
	; SNMP_ReceiveUDP: Waits for one UDP response until timeout and copies it into the caller buffer.
	; It returns the received byte count and warns when the packet reaches the receive buffer limit.
	; Inputs:
	; - connectionID.i: input value.
	; - *buf: pointer to the memory buffer being parsed or written.
	; - bufSize.i: input value.
	; - timeoutMs.i: timeout in milliseconds.
	; Outputs: updates *buf when used as output/in-out parameters.
	; Returns: number of bytes received before timeout; 0 on timeout or receive failure.
	Procedure.i SNMP_ReceiveUDP(connectionID.i, *buf, bufSize.i, timeoutMs.i = 2000)

		Protected startTime = ElapsedMilliseconds()
		Protected event, received

		; Run the loop until the Until condition becomes true.
		Repeat
			event = NetworkClientEvent(connectionID)

			If event = #PB_NetworkEvent_Data
				received = ReceiveNetworkData(connectionID, *buf, bufSize)

				If received = bufSize
					Debug "SNMP_ReceiveUDP: warning: received packet reached buffer limit (" + Str(bufSize) + " bytes)."
					Debug "SNMP_ReceiveUDP: packet may be truncated; reduce GETBULK/BULKWALK maxRepetitions."
				EndIf

				ProcedureReturn received
			EndIf

		Until ElapsedMilliseconds() - startTime > timeoutMs

		; Return failure for the current path.
		ProcedureReturn 0
	EndProcedure
	
	
	;-=== SNMP helpers and public utilities ===
	
	; SNMP_ReportOIDToString: Maps known SNMPv3 USM REPORT OIDs to readable diagnostic messages.
	; Unknown REPORT OIDs are returned with their numeric OID for troubleshooting.
	; Inputs:
	; - reportOID.s: input value.
	; Outputs: no output parameter.
	; Returns: readable REPORT error string, including the OID for unknown REPORT values.
	Procedure.s SNMP_ReportOIDToString(reportOID.s)

		; Choose the protocol or type-specific branch.
		Select reportOID

			Case "1.3.6.1.6.3.15.1.1.1.0"
				ProcedureReturn "Unsupported security level"

			Case "1.3.6.1.6.3.15.1.1.2.0"
				ProcedureReturn "Message not in time window (engineTime sync required)"

			Case "1.3.6.1.6.3.15.1.1.3.0"
				ProcedureReturn "Unknown user name"

			Case "1.3.6.1.6.3.15.1.1.4.0"
				ProcedureReturn "Unknown SNMP engine ID"

			Case "1.3.6.1.6.3.15.1.1.5.0"
				ProcedureReturn "Authentication failed (wrong digest)"

			Case "1.3.6.1.6.3.15.1.1.6.0"
				ProcedureReturn "Decryption error (privacy failure)"

			Default
				ProcedureReturn "Unknown SNMPv3 REPORT (" + reportOID + ")"

		EndSelect
	EndProcedure
	
	
	; SNMP_ErrorStatusToString: Maps SNMP PDU error-status integers to readable messages.
	; It covers standard SNMP errors and includes unknown numeric values in the fallback string.
	; Inputs:
	; - status.i: input value.
	; Outputs: no output parameter.
	; Returns: readable SNMP error-status string, including the numeric value for unknown errors.
	Procedure.s SNMP_ErrorStatusToString(status.i)

		; Choose the protocol or type-specific branch.
		Select status
			Case 0  : ProcedureReturn "No error"
			Case 1  : ProcedureReturn "Response message would be too large"
			Case 2  : ProcedureReturn "No such object"
			Case 3  : ProcedureReturn "Bad value"
			Case 4  : ProcedureReturn "Object is read-only"
			Case 5  : ProcedureReturn "General error"
			Case 6  : ProcedureReturn "No access to this object"
			Case 7  : ProcedureReturn "Wrong object type"
			Case 8  : ProcedureReturn "Wrong object length"
			Case 9  : ProcedureReturn "Wrong object encoding"
			Case 10 : ProcedureReturn "Wrong object value"
			Case 11 : ProcedureReturn "Object cannot be created"
			Case 12 : ProcedureReturn "Inconsistent value"
			Case 13 : ProcedureReturn "Resource unavailable"
			Case 14 : ProcedureReturn "Commit failed"
			Case 15 : ProcedureReturn "Undo failed"
			Case 16 : ProcedureReturn "Authorization error"
			Case 17 : ProcedureReturn "Object is not writable"
			Case 18 : ProcedureReturn "Inconsistent object name"
			Default
				ProcedureReturn "Unknown SNMP error (" + Str(status) + ")"
		EndSelect

	EndProcedure
	
	
	; SNMP_HandleReportWithoutTransaction: Propagates an unmatched SNMPv3 REPORT to all pending session transactions.
	; This prevents pending requests from waiting forever after a global USM error report.
	; Inputs:
	; - *sess.SNMPSession: session state, security configuration, and transport handle.
	; - reportOID.s: input value.
	; - reportValue.s: input value.
	; Outputs: updates *sess.SNMPSession when used as output/in-out parameters.
	; Returns:
	;   1 if at least one transaction was updated
	;   0 otherwise
	Procedure.i SNMP_HandleReportWithoutTransaction(*sess.SNMPSession, reportOID.s, reportValue.s)

		If *sess = 0
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		Protected updated = 0
		Protected *tx.SNMPTransaction

		; Iterate over all elements in the collection.
		ForEach *sess\transactionsByReqId()

			*tx = *sess\transactionsByReqId()

			If *tx <> 0 And *tx\state = #TX_PENDING

				*tx\state = #TX_ERROR
				*tx\reportOID   = reportOID
				*tx\reportValue = reportValue

				If *tx\userPtr <> 0
					SNMP_Walk_ContextSetError(*tx\userPtr, *tx)
				EndIf

				updated = 1
			EndIf
		Next

		ProcedureReturn updated
	EndProcedure


	; SNMP_SaveBinary: Writes a raw packet buffer to a file for debugging.
	; It validates the buffer, creates the file, writes the bytes, and closes it.
	; Inputs:
	; - filename.s: file path.
	; - *buf: pointer to the memory buffer being parsed or written.
	; - length.i: number of bytes to encode or skip.
	; Outputs: updates *buf when used as output/in-out parameters.
	; Returns: 1 when the buffer is written to the file; 0 on invalid input or file creation failure.
	Procedure.i SNMP_SaveBinary(filename.s, *buf, length.i)

		; Validate required pointers, handles, and sizes before use.
		If *buf = 0 Or length <= 0
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		Protected file = CreateFile(#PB_Any, filename)
		If file = 0
			ProcedureReturn 0
		EndIf

		WriteData(file, *buf, length)
		CloseFile(file)

		; Return success for this operation.
		ProcedureReturn 1
	EndProcedure


	;-=== Transactions handlers ===
	
	; SNMP_TxError: Returns the best readable error message for a transaction state.
	; It reports pending, timeout, REPORT, SNMP error-status, decode error, or unknown state.
	; Inputs:
	; - txHandle.i: opaque transaction handle.
	; Outputs: no output parameter.
	; Returns: readable transaction error string; empty string when the transaction completed successfully.
	Procedure.s SNMP_TxError(txHandle.i)

		Protected *tx.SNMPTransaction = txHandle

		If *tx = 0
			ProcedureReturn "Invalid transaction"
		EndIf

		; Choose the protocol or type-specific branch.
		Select *tx\state

			Case #TX_PENDING
				ProcedureReturn "Transaction still in progress"

			Case #TX_TIMEOUT
				If *tx\sess\securityLevel = #SNMP_SEC_LEVEL_AUTHPRIV
					ProcedureReturn "Timeout (possible wrong privacy password or unreachable agent)"
				EndIf
				ProcedureReturn "Transaction timeout"

			Case #TX_ERROR

				If *tx\reportOID <> ""
					ProcedureReturn SNMP_ReportOIDToString(*tx\reportOID)
				EndIf

				If *tx\response\errorStatus <> 0
					ProcedureReturn SNMP_ErrorStatusToString(*tx\response\errorStatus)
				EndIf

				If *tx\decodeError <> ""
					ProcedureReturn *tx\decodeError
				EndIf

				ProcedureReturn "Unknown SNMP error"

			Case #TX_DONE
				ProcedureReturn ""

			Default
				ProcedureReturn "Unknown transaction state"
		EndSelect

	EndProcedure
	
	
	; SNMP_FreeTx: Removes a transaction from the session map and frees its owned resources.
	; It releases the encoded request when owned, clears the structure, and frees the transaction.
	; Inputs:
	; - txHandle.i: opaque transaction handle.
	; Outputs: no output parameter.
	; Returns: no meaningful return value; the transaction is removed and freed when the handle is valid.
	Procedure.i SNMP_FreeTx(txHandle.i)

		Protected *tx.SNMPTransaction = txHandle

		If *tx = 0
			ProcedureReturn
		EndIf

		; Remove the lookup entry before freeing the object.
		DeleteMapElement(*tx\sess\transactionsByReqId(), Str(*tx\requestId))

		If *tx\ownsRequestMsg And *tx\requestMsg
			; Release an ASN.1 buffer after its bytes are no longer needed.
			ASN1_FreeBuffer(*tx\requestMsg)
		EndIf

		ClearStructure(*tx, SNMPTransaction)
		FreeStructure(*tx)
	EndProcedure
	
	
	; SNMP_CleanupFinishedTx: Frees all non-pending transactions belonging to a session.
	; It copies eligible pointers to a temporary list before deleting map entries.
	; Inputs:
	; - *sess.SNMPSession: session state, security configuration, and transport handle.
	; Outputs: updates *sess.SNMPSession when used as output/in-out parameters.
	; Returns: number of non-pending transactions freed; 0 for invalid session or nothing to clean.
	Procedure.i SNMP_CleanupFinishedTx(*sess.SNMPSession)

		If *sess = 0
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		Protected *tx.SNMPTransaction
		Protected cleaned.i = 0

		NewList txToFree.i()

		; Iterate over all elements in the collection.
		ForEach *sess\transactionsByReqId()
			*tx = *sess\transactionsByReqId()
			If *tx <> 0 And *tx\state <> #TX_PENDING
				AddElement(txToFree())
				txToFree() = *tx
			EndIf
		Next

		ForEach txToFree()
			*tx = txToFree()
			If *tx <> 0
				SNMP_FreeTx(*tx)
				cleaned + 1
			EndIf
		Next

		; Reset the list contents.
		ClearList(txToFree())

		ProcedureReturn cleaned

	EndProcedure
	
	
	; SNMP_CheckTimeouts: Processes timeout and retry logic for pending transactions.
	; It resends original requests while retries remain, otherwise marks timeout and updates WALK errors.
	; Inputs:
	; - *sess.SNMPSession: session state, security configuration, and transport handle.
	; Outputs: updates *sess.SNMPSession when used as output/in-out parameters.
	; Returns: no meaningful return value; pending transactions are resent or marked timed out in place.
	Procedure.i SNMP_CheckTimeouts(*sess.SNMPSession)

		Protected now = ElapsedMilliseconds()
		Protected *tx.SNMPTransaction

		; Iterate over all elements in the collection.
		ForEach *sess\transactionsByReqId()

			*tx = *sess\transactionsByReqId()

			If *tx\state = #TX_PENDING
				If now - *tx\sentAt >= *tx\timeoutMs
					If *tx\retriesLeft > 0
						*tx\retriesLeft - 1
						*tx\sentAt = now
						SNMP_SendRequest(*sess, *tx\requestMsg)
					Else
						*tx\state = #TX_TIMEOUT
						If *tx\userPtr <> 0
							SNMP_Walk_ContextSetError(*tx\userPtr, *tx)
						EndIf
					EndIf
				EndIf
			EndIf
		Next
	EndProcedure
	
	
	; SNMP_StartAsyncTx: Registers a prepared transaction in the session map and sends its request.
	; On socket or send failure it frees the transaction and returns 0.
	; Inputs:
	; - *sess.SNMPSession: session state, security configuration, and transport handle.
	; - *tx.SNMPTransaction: transaction state for one in-flight request.
	; Outputs: updates *sess.SNMPSession, *tx.SNMPTransaction when used as output/in-out parameters.
	; Returns: transaction pointer/handle when registered and sent; 0 when socket opening or send fails.
	Procedure.i SNMP_StartAsyncTx(*sess.SNMPSession, *tx.SNMPTransaction)

		; Validate required pointers, handles, and sizes before use.
		If *sess = 0 Or *tx = 0 Or *tx\requestMsg = 0
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		If SNMP_OpenUDPIfNeeded(*sess) = 0
			SNMP_FreeTx(*tx)
			ProcedureReturn 0
		EndIf

		; Register the object for later lookup.
		AddMapElement(*sess\transactionsByReqId(), Str(*tx\requestId))
		*sess\transactionsByReqId() = *tx

		; Reject invalid length or failed-operation states.
		If SNMP_SendRequest(*sess, *tx\requestMsg) <= 0
			SNMP_FreeTx(*tx)
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		ProcedureReturn *tx
	EndProcedure
	
	
	; SNMP_PDURequest: Creates, builds, and starts an asynchronous GET/GETNEXT/GETBULK transaction.
	; It assigns request-id/msgID, performs SNMPv3 discovery if needed, checks packet size, and sends the message.
	; Inputs:
	; - PDU_Type.i: PDU type used for the new transaction.
	; - session.i: opaque session handle.
	; - Array oids.s(1): array of dotted OID strings.
	; - maxRepetitions.i: GETBULK max-repetitions value.
	; Outputs: updates Array oids.s(1) when used as output/in-out parameters.
	; Returns: transaction pointer/handle for the started async request; 0 on validation, discovery, build, or send failure.
	Procedure.i SNMP_PDURequest(PDU_Type.i, session.i, Array oids.s(1), maxRepetitions.i = 0)

		Protected *sess.SNMPSession = session
		Protected *tx.SNMPTransaction
		Protected requestId.i

		If *sess = 0
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		; Allocate a new state object.
		*tx = AllocateStructure(SNMPTransaction)
		If *tx = 0
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		*tx\sess = *sess

		requestId = *sess\nextRequestId
		*sess\nextRequestId + 1

		*tx\requestId   = requestId
		*tx\pduTag      = PDU_Type
		*tx\state       = #TX_PENDING
		*tx\retriesLeft = *sess\defaultRetries
		*tx\timeoutMs   = *sess\defaultTimeoutMs
		*tx\sentAt      = ElapsedMilliseconds()
		*tx\nextSendAt  = *tx\sentAt
		*tx\retryCount  = 0
		*tx\reportOID   = ""
		*tx\reportValue = ""

		*tx\msgId = *sess\nextMsgId
		*sess\nextMsgId + 1

		; Choose the protocol or type-specific branch.
		Select PDU_Type

			Case #PDU_GET
				*tx\maxRepetitions = 0

			Case #PDU_GETNEXT
				*tx\maxRepetitions = 0

			Case #PDU_GETBULK

				If *sess\version = #SNMP_VERSION_1
					Debug "SNMP_GetBulk_Start: not supported in SNMPv1"
					SNMP_FreeTx(*tx)
					; Return failure for the current path.
					ProcedureReturn 0
				EndIf
				*tx\maxRepetitions = maxRepetitions

			Default
				Debug "SNMP_PDURequest: unsupported PDU type " + Str(PDU_Type)
				SNMP_FreeTx(*tx)
				ProcedureReturn 0

		EndSelect

		If *sess\version = #SNMP_VERSION_3 And *sess\engineID = ""
			If USM_EngineIdDiscovery(*sess) = 0
				SNMP_FreeTx(*tx)
				ProcedureReturn 0
			EndIf
		EndIf

		*tx\requestMsg = SNMP_BuildRequest(*sess, *tx, PDU_Type, oids())
		If *tx\requestMsg = 0
			SNMP_FreeTx(*tx)
			ProcedureReturn 0
		EndIf
		*tx\ownsRequestMsg = #True

		If *tx\requestMsg\size >= #SNMP_UDP_MAX_PACKET_SIZE
			Debug "SNMP_PDURequest: PDU too large (" + Str(*tx\requestMsg\size) + " bytes)"
			Debug "Split the request into smaller GET/SET operations"

			SNMP_FreeTx(*tx)
			ProcedureReturn 0
		EndIf

		ProcedureReturn SNMP_StartAsyncTx(*sess, *tx)
	EndProcedure


	; SNMP_Get_Start: Starts an asynchronous GET transaction for the supplied OID array.
	; It delegates to SNMP_PDURequest with the GET PDU selector.
	; Inputs:
	; - session.i: opaque session handle.
	; - Array oids.s(1): array of dotted OID strings.
	; Outputs: updates Array oids.s(1) when used as output/in-out parameters.
	; Returns: transaction pointer/handle for the started GET request, or 0 on failure.
	Procedure.i SNMP_Get_Start(session.i, Array oids.s(1))
		ProcedureReturn SNMP_PDURequest(#PDU_GET, session, oids())
	EndProcedure
	
	
	; SNMP_GetNext_Start: Starts an asynchronous GETNEXT transaction for the supplied OID array.
	; It delegates to SNMP_PDURequest with the GETNEXT PDU selector.
	; Inputs:
	; - session.i: opaque session handle.
	; - Array oids.s(1): array of dotted OID strings.
	; Outputs: updates Array oids.s(1) when used as output/in-out parameters.
	; Returns: transaction pointer/handle for the started GETNEXT request, or 0 on failure.
	Procedure.i SNMP_GetNext_Start(session.i, Array oids.s(1))
		ProcedureReturn SNMP_PDURequest(#PDU_GETNEXT, session, oids())
	EndProcedure
	
	
	; SNMP_GetBulk_Start: Starts an asynchronous GETBULK transaction for the supplied OID array.
	; It delegates to SNMP_PDURequest with the GETBULK PDU selector.
	; Inputs:
	; - session.i: opaque session handle.
	; - Array oids.s(1): array of dotted OID strings.
	; - maxRep.i: GETBULK max-repetitions value.
	; Outputs: updates Array oids.s(1) when used as output/in-out parameters.
	; Returns: transaction pointer/handle for the started GETBULK request, or 0 on failure.
	Procedure.i SNMP_GetBulk_Start(session.i, Array oids.s(1), maxRep.i)
		ProcedureReturn SNMP_PDURequest(#PDU_GETBULK, session, oids(), maxRep)
	EndProcedure

	
	; SNMP_Walk_Start: Starts the first asynchronous WALK request for a base OID using GETNEXT.
	; It creates a WALK context, sends the first request, and attaches that context to the transaction.
	; Inputs:
	; - session.i: opaque session handle.
	; - baseOID.s: root OID used by WALK.
	; Outputs: no output parameter.
	; Returns: first WALK transaction handle, or 0 when session/baseOID/context/request creation fails.
	Procedure.i SNMP_Walk_Start(session.i, baseOID.s)

		Protected *sess.SNMPSession = session
		Protected *ctx.SNMPWalkContext
		Protected *tx.SNMPTransaction

		; Validate required pointers, handles, and sizes before use.
		If *sess = 0 Or baseOID = ""
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		; Allocate a new state object.
		*ctx = AllocateStructure(SNMPWalkContext)
		If *ctx = 0
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		*ctx\baseOID    = baseOID
		*ctx\currentOID = baseOID
		*ctx\useBulk    = #False
		*ctx\finished   = #False

		Dim oidArr.s(0)
		oidArr(0) = *ctx\currentOID

		*tx = SNMP_PDURequest(#PDU_GETNEXT, *sess, oidArr())

		If *tx = 0
			FreeStructure(*ctx)
			ProcedureReturn 0
		EndIf

		*tx\userPtr = *ctx

		ProcedureReturn *tx
	EndProcedure
	
	
	; SNMP_BulkWalk_Start: Starts the first asynchronous BULKWALK request for a base OID using GETBULK.
	; It creates a WALK context, sends the first request, and attaches that context to the transaction.
	; Inputs:
	; - session.i: opaque session handle.
	; - baseOID.s: root OID used by WALK.
	; - maxRepetitions.i: GETBULK max-repetitions value.
	; Outputs: no output parameter.
	; Returns: first BULKWALK transaction handle, or 0 when unsupported by SNMPv1 or creation fails.
	Procedure.i SNMP_BulkWalk_Start(session.i, baseOID.s, maxRepetitions.i)

		Protected *sess.SNMPSession = session
		Protected *ctx.SNMPWalkContext
		Protected *tx.SNMPTransaction

		; Validate required pointers, handles, and sizes before use.
		If *sess = 0 Or baseOID = ""
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		If *sess\version = #SNMP_VERSION_1
			Debug "SNMP_BulkWalk_Start: not supported in SNMPv1"
			ProcedureReturn 0
		EndIf

		; Allocate a new state object.
		*ctx = AllocateStructure(SNMPWalkContext)
		If *ctx = 0
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		*ctx\baseOID        = baseOID
		*ctx\currentOID     = baseOID
		*ctx\useBulk        = #True
		*ctx\maxRepetitions = maxRepetitions
		*ctx\finished       = #False

		Dim oidArr.s(0)
		oidArr(0) = *ctx\currentOID

		*tx = SNMP_PDURequest(#PDU_GETBULK, *sess, oidArr(), maxRepetitions)

		If *tx = 0
			FreeStructure(*ctx)
			ProcedureReturn 0
		EndIf

		*tx\userPtr = *ctx

		ProcedureReturn *tx
	EndProcedure


	;-=== Transport, sessions, and transactions ===
	
	; SNMP_PollSession: Reads one queued UDP packet for a session and updates the matching transaction.
	; It handles v1/v2c, SNMPv3 authNoPriv/authPriv, REPORT errors, truncation warnings, and WALK continuation.
	; Inputs:
	; - *sess.SNMPSession: session state, security configuration, and transport handle.
	; Outputs: updates *sess.SNMPSession when used as output/in-out parameters.
	; Returns: 1 when a packet was handled or intentionally ignored; 0 when no packet is available or socket is invalid.
	Procedure.i SNMP_PollSession(*sess.SNMPSession)

		Protected event, recvLen
		Protected possibleTruncation.i = #False
		Protected bufferSize = #SNMP_UDP_MAX_PACKET_SIZE
		Static *buf

		If *buf = 0
			; Allocate temporary memory owned by this procedure.
			*buf = AllocateMemory(bufferSize)
			If *buf = 0 : ProcedureReturn 0 : EndIf
		EndIf

		If *sess\udpsocket = 0
			Debug "SNMP_PollSession : invalid udp socket"
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		event = NetworkClientEvent(*sess\udpsocket)
		If event <> #PB_NetworkEvent_Data
			ProcedureReturn 0
		EndIf

		recvLen = ReceiveNetworkData(*sess\udpsocket, *buf, bufferSize)
		; Reject invalid length or failed-operation states.
		If recvLen <= 0
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		If recvLen = bufferSize
			possibleTruncation = #True
			Debug "SNMP_PollSession: warning: received packet reached UDP buffer limit (" + Str(bufferSize) + " bytes)."
			Debug "SNMP_PollSession: response may be truncated. Reduce GETBULK/BULKWALK maxRepetitions."
		EndIf

		Protected requestId.i
		Protected *tx.SNMPTransaction
		Protected scopedLen.INTEGER
		Protected *scoped
		Protected ok = 0

		; Read the outer SNMP version before selecting the decoder.
		Protected version = USM_ExtractVersion(*buf, recvLen)
		; Choose the protocol or type-specific branch.
		Select version

			Case #SNMP_VERSION_1, #SNMP_VERSION_2C

				requestId = USM_ExtractRequestId_V2c(*buf, recvLen)
				If requestId < 0
					; Return success for this operation.
					ProcedureReturn 1
				EndIf

				; Find the transaction matching the decoded request-id.
				If Not FindMapElement(*sess\transactionsByReqId(), Str(requestId))

					; Return success for this operation.
					ProcedureReturn 1
				EndIf

				*tx = *sess\transactionsByReqId()
				ok = SNMP_DecodeCommunityResponse(*sess, *buf, recvLen, *tx\response)

			Case #SNMP_VERSION_3

				Protected tmpResp.SNMP_Response

				If *sess\securityLevel = #SNMP_SEC_LEVEL_AUTHPRIV

					; Decrypt authPriv data before correlating the response.
					*scoped = SNMPv3_DecryptAuthPrivResponse(*sess, *buf, recvLen, @scopedLen)
					If *scoped = 0
						; Return success for this operation.
						ProcedureReturn 1
					EndIf

					requestId = USM_ExtractRequestId_FromScopedPDU(*scoped, scopedLen\i)
					If requestId < 0
						; Release temporary memory on this path.
						FreeMemory(*scoped)
						; Return success for this operation.
						ProcedureReturn 1
					EndIf

					If requestId = 0
						; Decode values from the correlated ScopedPDU.
						ScopedPDU_ParseVarBindList(*scoped, scopedLen\i, tmpResp)
						If ArraySize(tmpResp\values()) >= 0
							SNMP_HandleReportWithoutTransaction(*sess, tmpResp\values(0)\oid, tmpResp\values(0)\value)
						EndIf
						; Release temporary memory on this path.
						FreeMemory(*scoped)
						; Return success for this operation.
						ProcedureReturn 1
					EndIf

					; Find the transaction matching the decoded request-id.
					If Not FindMapElement(*sess\transactionsByReqId(), Str(requestId))
						; Release temporary memory on this path.
						FreeMemory(*scoped)
						; Return success for this operation.
						ProcedureReturn 1
					EndIf

					*tx = *sess\transactionsByReqId()
					; Decode values from the correlated ScopedPDU.
					ok = ScopedPDU_ParseVarBindList(*scoped, scopedLen\i, *tx\response)
					; Release temporary memory on this path.
					FreeMemory(*scoped)

				Else

					If *sess\securityLevel = #SNMP_SEC_LEVEL_AUTHNOPRIV
						; Verify authNoPriv HMAC before parsing the ScopedPDU.
						If SNMPv3_VerifyAuthNoPriv(*sess, *buf, recvLen) = 0
							; Return success for this operation.
							ProcedureReturn 1
						EndIf
					EndIf

					Protected msgDataOff.INTEGER
					Protected tag = USM_ExtractMsgDataTag(*buf, recvLen, @msgDataOff)

					If tag <> #ASN_SEQUENCE
						ProcedureReturn 1
					EndIf

					Protected off.INTEGER
					Protected scopedTag.INTEGER
					Protected scopedValueLen.INTEGER
					off\i = msgDataOff\i

					If ASN1_ReadTagSafe(*buf, recvLen, off, scopedTag) = #False Or scopedTag\i <> #ASN_SEQUENCE
						ProcedureReturn 1
					EndIf
					If ASN1_ReadLengthSafe(*buf, recvLen, off, scopedValueLen) = #False
						ProcedureReturn 1
					EndIf

					Protected scopedTLVLen = off\i - msgDataOff\i + scopedValueLen\i
					*scoped = *buf + msgDataOff\i
					scopedLen\i = scopedTLVLen

					requestId = USM_ExtractRequestId_FromScopedPDU(*scoped, scopedLen\i)

					If requestId = 0
						; Decode values from the correlated ScopedPDU.
						ScopedPDU_ParseVarBindList(*scoped, scopedLen\i, tmpResp)
						If ArraySize(tmpResp\values()) >= 0
							SNMP_HandleReportWithoutTransaction(*sess, tmpResp\values(0)\oid, tmpResp\values(0)\value)
						EndIf
						; Return success for this operation.
						ProcedureReturn 1
					EndIf

					If requestId < 0
						ProcedureReturn 1
					EndIf

					; Find the transaction matching the decoded request-id.
					If Not FindMapElement(*sess\transactionsByReqId(), Str(requestId))
						; Return success for this operation.
						ProcedureReturn 1
					EndIf

					*tx = *sess\transactionsByReqId()

					; Decode values from the correlated ScopedPDU.
					ok = ScopedPDU_ParseVarBindList(*scoped, scopedLen\i, *tx\response)
				EndIf

			Default
				; Return success for this operation.
				ProcedureReturn 1

		EndSelect

		If *tx
			If ok = 1

				If *tx\response\errorStatus <> 0

					*tx\state = #TX_ERROR

					If *tx\userPtr <> 0
						SNMP_Walk_ContextSetError(*tx\userPtr, *tx)
					EndIf

					ProcedureReturn 1
				EndIf

				*tx\state = #TX_DONE

				If *tx\userPtr <> 0
					Protected *ctx.SNMPWalkContext = *tx\userPtr
					Protected i, oid$, value$
					Protected *nextTx.SNMPTransaction
					Protected *w.SNMP_WalkBuilder
					Protected *sink.SNMP_CollectSink

					; Process each item in sequence.
					For i = 0 To ArraySize(*tx\response\values())

						oid$   = *tx\response\values(i)\oid
						value$ = *tx\response\values(i)\value

						If oid$ = ""
							*ctx\finished = #True
							If *tx\decodeError = ""
								*tx\decodeError = "WALK stopped: empty OID in response"
							EndIf
							Break
						EndIf

						If SNMP_OIDIsInSubtree(*ctx\baseOID, oid$) = #False
							*ctx\finished = #True
							Break
						EndIf

						; Reject invalid length or failed-operation states.
						If SNMP_OIDCompare(oid$, *ctx\currentOID) <= 0
							*ctx\finished = #True
							If *tx\decodeError = ""
								*tx\decodeError = "WALK stopped: agent returned a non-increasing OID (" + oid$ + ")"
							EndIf
							Break
						EndIf

						; Choose the protocol or type-specific branch.
						Select *ctx\targetType

							Case #WALK_TARGET_BUILDER
								*w = *ctx\targetPtr
								If *w
									*w\results(oid$)\value   = value$
									*w\results(oid$)\asnType = *tx\response\values(i)\asnType
								EndIf

							Case #WALK_TARGET_SINK
								*sink = *ctx\targetPtr
								If *sink
									*sink\results(oid$)\value   = value$
									*sink\results(oid$)\asnType = *tx\response\values(i)\asnType
								EndIf

						EndSelect

						If *ctx\onResult
							Protected callback.SNMP_GetResultCallback = *ctx\onResult
							callback(oid$, value$, *ctx\callbackUserData)
						EndIf

						*ctx\currentOID = oid$

					Next

					If *ctx\finished = #False

						Dim oidArr.s(0)
						oidArr(0) = *ctx\currentOID

						If *ctx\useBulk
							*nextTx = SNMP_PDURequest(#PDU_GETBULK, *tx\sess, oidArr(), *ctx\maxRepetitions)
						Else
							*nextTx = SNMP_PDURequest(#PDU_GETNEXT, *tx\sess, oidArr())
						EndIf

						If *nextTx
							*nextTx\userPtr = *ctx
						Else
							*tx\state = #TX_ERROR
							*tx\decodeError = "Unable to start next WALK transaction"
							SNMP_Walk_ContextSetError(*ctx, *tx)
							FreeStructure(*ctx)
						EndIf

					Else

						Select *ctx\targetType
							Case #WALK_TARGET_BUILDER
								*w = *ctx\targetPtr
								If *w
									If *tx\decodeError = ""
										*w\finished = #True
									Else
										*tx\state = #TX_ERROR
										SNMP_Walk_ContextSetError(*ctx, *tx)
									EndIf
								EndIf

							Case #WALK_TARGET_SINK

						EndSelect

						FreeStructure(*ctx)
					EndIf
				EndIf

			Else
				If possibleTruncation
					*tx\decodeError = "Unable to decode SNMP response: packet reached UDP receive limit and may be truncated. Reduce GETBULK/BULKWALK maxRepetitions."
				Else
					*tx\decodeError = "Unable to decode SNMP response (invalid PDU or ASN.1)"
				EndIf

				*tx\state = #TX_ERROR

				If *tx\userPtr <> 0
					SNMP_Walk_ContextSetError(*tx\userPtr, *tx)
				EndIf
			EndIf
		EndIf

		; Return success for this operation.
		ProcedureReturn 1
	EndProcedure
	
	
	; SNMP_Poll: Polls all registered sessions for responses and then applies timeout processing.
	; It drains immediately available packets per session before checking retries and timeouts.
	; Inputs: none.
	; Outputs: no output parameter.
	; Returns: number of packets handled across all sessions during this poll cycle.
	Procedure.i SNMP_Poll()
		Protected handled

		; Iterate over all elements in the collection.
		ForEach g_sessions()
			; Run the loop until the Until condition becomes true.
			Repeat
				handled = SNMP_PollSession(g_sessions())
			Until handled = 0
			SNMP_CheckTimeouts(g_sessions())
		Next
	EndProcedure
	
	
	; SNMP_HasPendingTransactions: Reports whether a session still has at least one pending transaction.
	; Synchronous APIs use it to keep polling until all work has completed or failed.
	; Inputs:
	; - session.i: opaque session handle.
	; Outputs: no output parameter.
	; Returns: #True when at least one transaction is pending; #False otherwise.
	Procedure.i SNMP_HasPendingTransactions(session.i)

		Protected *sess.SNMPSession = session
		Protected *tx.SNMPTransaction

		If *sess = 0
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf

		; Iterate over all elements in the collection.
		ForEach *sess\transactionsByReqId()
			*tx = *sess\transactionsByReqId()
			If *tx\state = #TX_PENDING
				; Return #True after successful completion.
				ProcedureReturn #True
			EndIf
		Next

		; Return #False for failed validation.
		ProcedureReturn #False
	EndProcedure
	
	
	;-=== Public session builder API ===
	
	; SNMP_CreateSessionInternal: Allocates and initializes the common session object.
	; It sets defaults, counters, transaction map, and registers the session in g_sessions.
	; Inputs:
	; - target.s: agent host name or IP address.
	; - port.i: agent UDP port.
	; Outputs: no output parameter.
	; Returns: pointer to an initialized SNMPSession, or 0 on allocation failure.
	Procedure.i SNMP_CreateSessionInternal(target.s, port.i = 161)

		Protected *sess.SNMPSession

		; Allocate a new state object.
		*sess = AllocateStructure(SNMPSession)
		If *sess = 0
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		ClearStructure(*sess, SNMPSession)

		NewMap *sess\transactionsByReqId()

		*sess\host = target
		*sess\port = port
		*sess\version       = 0
		*sess\community     = ""
		*sess\securityLevel = #SNMP_SEC_LEVEL_NOAUTH
		*sess\securityName  = ""
		*sess\authProtocol  = 0
		*sess\authPassword  = ""
		*sess\privProtocol  = 0
		*sess\privPassword  = ""
		*sess\engineID    = ""
		*sess\engineBoots = 0
		*sess\engineTime  = 0
		*sess\udpsocket = 0
		*sess\nextRequestId      = 1
		*sess\nextMsgId          = 1
		*sess\nextDiscoveryReqId = 1
		*sess\defaultTimeoutMs   = 2000
		*sess\defaultRetries     = 2
		*sess\discoveryTimeoutMs = 2000

		AddElement(g_sessions())
		g_sessions() = *sess

		ProcedureReturn *sess
	EndProcedure
	
	
	; SNMP_CreateV2Session: Creates a community-based SNMP v1/v2c session for a target agent.
	; It stores target, port, community, version #SNMP_VERSION_2C, and request defaults.
	; Inputs:
	; - target.s: agent host name or IP address.
	; - port.i: agent UDP port.
	; - community.s: SNMP v1/v2c community string.
	; Outputs: no output parameter.
	; Returns: opaque session handle for a community session, or 0 on allocation failure.
	Procedure.i SNMP_CreateV2Session(target.s, port.i = 161, community.s = "public")

		If community = ""
			Debug "SNMP_CreateV2Session: community is empty"
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		Protected *sess.SNMPSession

		*sess = SNMP_CreateSessionInternal(target, port)
		If *sess = 0
			Debug "SNMP_CreateV2Session: SNMP_CreateSessionInternal has failed"
			ProcedureReturn 0
		EndIf

		*sess\version   = #SNMP_VERSION_2C
		*sess\community = community

		ProcedureReturn *sess
	EndProcedure
	
	
	; SNMP_CreateV3Session: Creates and configures an SNMPv3 USM session.
	; It validates security/auth/privacy combinations, initializes OpenSSL, sets sizes, and stores credentials.
	; Inputs:
	; - target.s: agent host name or IP address.
	; - port.i: agent UDP port.
	; - user.s: SNMPv3 USM username.
	; - securityLevel.i: USM security level constant.
	; - authProto.i: authentication protocol constant.
	; - authPass.s: authentication password.
	; - privProto.i: privacy protocol constant.
	; - privPass.s: privacy password.
	; Outputs: no output parameter.
	; Returns: opaque SNMPv3 session handle, or 0 on invalid security settings/OpenSSL/allocation failure.
	Procedure.i SNMP_CreateV3Session(target.s, port.i, user.s, securityLevel.i, authProto.i, authPass.s, privProto.i, privPass.s)

		; Reject invalid length or failed-operation states.
		If target = "" Or user = "" Or port <= 0 Or port > 65535
			Debug "SNMP_CreateV3Session: invalid parameters (target/port/user)"
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		If SNMP_EnsureOpenSSL() = #False
			Debug "SNMP_CreateV3Session: OpenSSL initialization failed"
			ProcedureReturn 0
		EndIf

		; Choose the protocol or type-specific branch.
		Select securityLevel
			Case #SNMP_SEC_LEVEL_NOAUTH

			Case #SNMP_SEC_LEVEL_AUTHNOPRIV
				If authProto = #SNMP_AUTH_NONE Or authPass = ""
					Debug "SNMP_CreateV3Session: authNoPriv requires auth credentials"
					; Return failure for the current path.
					ProcedureReturn 0
				EndIf

				If Len(authPass) < 8
					Debug "SNMP_CreateV3Session: authPassword too short"
					ProcedureReturn 0
				EndIf

			Case #SNMP_SEC_LEVEL_AUTHPRIV
				If authProto = #SNMP_AUTH_NONE Or privProto = #SNMP_PRIV_NONE
					Debug "SNMP_CreateV3Session: authPriv requires auth + priv protocols"
					ProcedureReturn 0
				EndIf

				If authPass = "" Or privPass = ""
					Debug "SNMP_CreateV3Session: authPriv requires passwords"
					ProcedureReturn 0
				EndIf

				If Len(authPass) < 8 Or Len(privPass) < 8
					Debug "SNMP_CreateV3Session: passwords too short"
					ProcedureReturn 0
				EndIf

			Default
				Debug "SNMP_CreateV3Session: invalid security level"
				ProcedureReturn 0
		EndSelect

		Protected *sess.SNMPSession

		*sess = SNMP_CreateSessionInternal(target, port)
		If *sess = 0
			Debug "SNMP_CreateV3Session: SNMP_CreateSessionInternal has failed"
			ProcedureReturn 0
		EndIf

		*sess\version       = #SNMP_VERSION_3
		*sess\securityLevel = securityLevel
		*sess\securityName  = user
		*sess\authProtocol  = authProto
		*sess\authPassword  = authPass

		; Choose the protocol or type-specific branch.
		Select authProto

			Case #SNMP_AUTH_NONE
				*sess\authDigestLen  = 0
				*sess\authParamLen   = 0
				*sess\authKeyLen     = 0
				*sess\privKeyBaseLen = 0

			Case #SNMP_AUTH_MD5
				*sess\authDigestLen  = 16
				*sess\authParamLen   = 12
				*sess\authKeyLen     = 16
				*sess\privKeyBaseLen = 16

			Case #SNMP_AUTH_SHA1
				*sess\authDigestLen  = 20
				*sess\authParamLen   = 12
				*sess\authKeyLen     = 20
				*sess\privKeyBaseLen = 20

			Case #SNMP_AUTH_SHA256
				*sess\authDigestLen  = 32
				*sess\authParamLen   = 24
				*sess\authKeyLen     = 32
				*sess\privKeyBaseLen = 32

			Case #SNMP_AUTH_SHA384
				*sess\authDigestLen  = 48
				*sess\authParamLen   = 32
				*sess\authKeyLen     = 48
				*sess\privKeyBaseLen = 48

			Case #SNMP_AUTH_SHA512
				*sess\authDigestLen  = 64
				*sess\authParamLen   = 48
				*sess\authKeyLen     = 64
				*sess\privKeyBaseLen = 64

			Default
				Debug "SNMP_CreateV3Session: unsupported auth protocol"
				SNMP_DestroySession(*sess)
				ProcedureReturn
		EndSelect

		If securityLevel = #SNMP_SEC_LEVEL_AUTHPRIV

			*sess\privProtocol = privProto
			*sess\privPassword = privPass

			Select privProto
				Case #SNMP_PRIV_AES
					*sess\privCipherKeyLen = 16
					*sess\privIVLen        = 16

				Case #SNMP_PRIV_AES192
					*sess\privCipherKeyLen = 24
					*sess\privIVLen        = 16

				Case #SNMP_PRIV_AES256
					*sess\privCipherKeyLen = 32
					*sess\privIVLen        = 16

				Case #SNMP_PRIV_DES
					*sess\privCipherKeyLen = 8
					*sess\privIVLen        = 8

				Default
					Debug "SNMP_CreateV3Session: unsupported priv protocol"
					ProcedureReturn
			EndSelect

		Else
			*sess\privProtocol      = #SNMP_PRIV_NONE
			*sess\privPassword      = ""
			*sess\privCipherKeyLen  = 0
			*sess\privIVLen         = 0
		EndIf

		ProcedureReturn *sess
	EndProcedure
	
	
	; SNMP_DestroySession: Destroys an SNMP session and every transaction still attached to it.
	; It frees transactions, closes UDP, removes the session from g_sessions, clears credentials, and frees memory.
	; Inputs:
	; - session.i: opaque session handle.
	; Outputs: no output parameter.
	; Returns: #True when the session is destroyed; #False when the handle is invalid.
	Procedure.i SNMP_DestroySession(session.i)

		Protected *sess.SNMPSession = session
		Protected key.s

		If *sess = 0
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		Protected *tx.SNMPTransaction
		Protected NewList txToFree.i()

		; Iterate over all elements in the collection.
		ForEach *sess\transactionsByReqId()
			*tx = *sess\transactionsByReqId()

			If *tx <> 0 And *tx\sess = *sess
				AddElement(txToFree())
				txToFree() = *tx
			EndIf
		Next

		ForEach txToFree()
			*tx = txToFree()

			If *tx <> 0
				*tx\state = #TX_ERROR
				SNMP_FreeTx(*tx)
			EndIf
		Next

		; Reset the list contents.
		ClearList(txToFree())
		; Reset the map contents.
		ClearMap(*sess\transactionsByReqId())

		If *sess\udpsocket <> 0
			CloseNetworkConnection(*sess\udpsocket)
			*sess\udpsocket = 0
		EndIf

		*sess\community     = ""
		*sess\securityName  = ""
		*sess\authPassword  = ""
		*sess\privPassword  = ""
		*sess\engineID      = ""
		*sess\authProtocol  = 0
		*sess\privProtocol  = 0
		*sess\engineBoots   = 0
		*sess\engineTime    = 0

		; Iterate over all elements in the collection.
		ForEach g_sessions()
			If g_sessions() = *sess
				DeleteElement(g_sessions())
				Break
			EndIf
		Next

		ClearStructure(*sess, SNMPSession)
		FreeStructure(*sess)

	EndProcedure
	
	
	; SNMP_SetDefaultTimeout: Performs the SNMP operation indicated by its name using session, transaction, or builder state.
	; It validates inputs, updates the related SNMP structure, and returns the operation status or value.
	; Inputs:
	; - session.i: opaque session handle.
	; - timeoutMs.i: timeout in milliseconds.
	; Outputs: no output parameter.
	; Returns: #True when the timeout is stored; #False when the session handle is invalid.
	Procedure.i SNMP_SetDefaultTimeout(session.i, timeoutMs.i)

		Protected *sess.SNMPSession = session
		If *sess = 0
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf

		If timeoutMs < 100
			timeoutMs = 100
		ElseIf timeoutMs > 60000
			timeoutMs = 60000
		EndIf

		*sess\defaultTimeoutMs = timeoutMs
		; Return #True after successful completion.
		ProcedureReturn #True
	EndProcedure
	
	
	; SNMP_SetDefaultRetries: Performs the SNMP operation indicated by its name using session, transaction, or builder state.
	; It validates inputs, updates the related SNMP structure, and returns the operation status or value.
	; Inputs:
	; - session.i: opaque session handle.
	; - retries.i: retry count.
	; Outputs: no output parameter.
	; Returns: #True when the retry count is stored; #False when the session handle is invalid.
	Procedure.i SNMP_SetDefaultRetries(session.i, retries.i)

		Protected *sess.SNMPSession = session
		If *sess = 0
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf


		If retries < 0
			retries = 0
		ElseIf retries > 10
			retries = 10
		EndIf

		*sess\defaultRetries = retries
		; Return #True after successful completion.
		ProcedureReturn #True
	EndProcedure


	;-=== Public GET builder API ===
	
	; SNMP_Get_Create: allocates and initializes a GET builder.
	; It reads or updates SNMP_GetBuilder state, result maps, or last-error fields.
	; Inputs:
	; - session.i: opaque session handle.
	; Outputs: no output parameter.
	; Returns: GET builder handle, or 0 when the session handle is invalid or allocation fails.
	Procedure.i SNMP_Get_Create(session.i)

		; Allocate a new state object.
		Protected *get.SNMP_GetBuilder = AllocateStructure(SNMP_GetBuilder)
		If *get = 0
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		*get\session = session

		NewList *get\items()
		NewMap  *get\results()

		*get\pduType 			  = #PDU_GET
		*get\maxRepetitions 	  = 0
		*get\lastErrorStatus   = 0
		*get\lastErrorIndex    = 0
		*get\lastErrorOID      = ""
		*get\lastSecurityError = ""
		*get\lastDecodeError   = ""

		ProcedureReturn *get
	EndProcedure
	
	
	; SNMP_Get_Add: adds one OID to the GET request list.
	; It reads or updates SNMP_GetBuilder state, result maps, or last-error fields.
	; Inputs:
	; - getHandle.i: opaque GET builder handle.
	; - oid.s: dotted OID string.
	; Outputs: no output parameter.
	; Returns: #True when the OID is appended; #False when the builder or OID is invalid.
	Procedure.i SNMP_Get_Add(getHandle.i, oid.s)

		Protected *get.SNMP_GetBuilder = getHandle

		If *get = 0
			Debug "SNMP_GetAdd: invalid GET builder"
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf

		If oid = ""
			Debug "SNMP_GetAdd: empty OID"
			ProcedureReturn #False
		EndIf

		AddElement(*get\items())
		*get\items()\oid = oid

		; Return #True after successful completion.
		ProcedureReturn #True
	EndProcedure
	
	
	; SNMP_Get_Execute: executes the GET builder synchronously and stores decoded results.
	; It reads or updates SNMP_GetBuilder state, result maps, or last-error fields.
	; Inputs:
	; - getHandle.i: opaque GET builder handle.
	; Outputs: no output parameter.
	; Returns: #True when the request completes without SNMP error; #False on timeout, security, decode, or SNMP error.
	Procedure.i SNMP_Get_Execute(getHandle.i)

		Protected *get.SNMP_GetBuilder = getHandle
		; Validate required pointers, handles, and sizes before use.
		If *get = 0 Or ListSize(*get\items()) = 0
			Debug "SNMP_GetExecute: nothing to commit"
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf

		; Reset the map contents.
		ClearMap(*get\results())
		*get\lastErrorStatus   = 0
		*get\lastErrorIndex    = 0
		*get\lastErrorOID      = ""
		*get\lastSecurityError = ""
		*get\lastDecodeError   = ""

		Protected count = ListSize(*get\items()) - 1
		Dim oids.s(count)

		Protected i = 0
		; Iterate over all elements in the collection.
		ForEach *get\items()
			oids(i) = *get\items()\oid
			i + 1
		Next

		Protected *tx.SNMPTransaction
		; Choose the protocol or type-specific branch.
		Select *get\pduType
			Case #PDU_GET
				*tx = SNMP_Get_Start(*get\session, oids())
			Case #PDU_GETNEXT
				*tx = SNMP_GetNext_Start(*get\session, oids())
			Case #PDU_GETBULK
				*tx = SNMP_GetBulk_Start(*get\session, oids(), *get\maxRepetitions)
		EndSelect

		If *tx = 0
			*get\lastSecurityError = "Unable to create GET transaction"
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf

		; Continue until the parser or state reaches its stop condition.
		While SNMP_HasPendingTransactions(*get\session)
			SNMP_Poll()
			Delay(5)
		Wend

		If *tx\state = #TX_DONE And *tx\response\errorStatus = 0
			; Reset the map contents.
			ClearMap(*get\results())

			; Process each item in sequence.
			For i = 0 To ArraySize(*tx\response\values())
				*get\results(*tx\response\values(i)\oid)\value = *tx\response\values(i)\value
				*get\results(*tx\response\values(i)\oid)\asnType = *tx\response\values(i)\asnType
			Next

			SNMP_CleanupFinishedTx(*get\session)

			; Return #True after successful completion.
			ProcedureReturn #True
		EndIf

		If *tx\response\errorStatus <> 0
			*get\lastErrorStatus = *tx\response\errorStatus
			*get\lastErrorIndex  = *tx\response\errorIndex

			If *tx\response\errorIndex > 0 And *tx\response\errorIndex <= ListSize(*get\items())
				SelectElement(*get\items(), *tx\response\errorIndex - 1)
				*get\lastErrorOID = *get\items()\oid
			EndIf
		Else
			*get\lastSecurityError = SNMP_TxError(*tx)

			If *tx\decodeError <> ""
				*get\lastDecodeError = *tx\decodeError
			EndIf
		EndIf

		SNMP_CleanupFinishedTx(*get\session)
		; Return #False for failed validation.
		ProcedureReturn #False
	EndProcedure
	
	
	; SNMP_Get_Clear: clears OIDs, results, and errors from the GET builder.
	; It reads or updates SNMP_GetBuilder state, result maps, or last-error fields.
	; Inputs:
	; - getHandle.i: opaque GET builder handle.
	; Outputs: no output parameter.
	; Returns: #True when the builder is cleared; #False when the handle is invalid.
	Procedure.i SNMP_Get_Clear(getHandle.i)

		Protected *get.SNMP_GetBuilder = getHandle
		If *get = 0
			ProcedureReturn
		EndIf

		; Reset the list contents.
		ClearList(*get\items())

		; Reset the map contents.
		ClearMap(*get\results())

		*get\lastErrorStatus   = 0
		*get\lastErrorIndex    = 0
		*get\lastErrorOID      = ""
		*get\lastSecurityError = ""
		*get\lastDecodeError   = ""

	EndProcedure
	
	
	; SNMP_Get_Free: frees a GET builder.
	; It reads or updates SNMP_GetBuilder state, result maps, or last-error fields.
	; Inputs:
	; - getHandle.i: opaque GET builder handle.
	; Outputs: no output parameter.
	; Returns: #True when the builder is freed; #False when the handle is invalid.
	Procedure.i SNMP_Get_Free(getHandle.i)

		Protected *get.SNMP_GetBuilder = getHandle
		If *get = 0
			ProcedureReturn
		EndIf
		
		; Reset the list contents.
		ClearList(*get\items())
		; Reset the map contents.
		ClearMap(*get\results())

		FreeStructure(*get)

	EndProcedure
	
	
	; SNMP_Get_SetPdu: sets GET, GETNEXT, or GETBULK mode for the builder.
	; It reads or updates SNMP_GetBuilder state, result maps, or last-error fields.
	; Inputs:
	; - getHandle.i: opaque GET builder handle.
	; - pduType.i: public PDU type selected by the caller.
	; - maxRepetitions.i: GETBULK max-repetitions value.
	; Outputs: no output parameter.
	; Returns: #True when the PDU mode is accepted; #False for invalid handle or unsupported PDU selector.
	Procedure.i SNMP_Get_SetPdu(getHandle.i, pduType.i, maxRepetitions.i = 0)

		Protected *get.SNMP_GetBuilder = getHandle
		If *get = 0
			Debug "SNMP_Get_SetPdu: invalid GET handle"
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf

		If ListSize(*get\items()) > 0
			If *get\pduType <> pduType
				Debug "SNMP_Get_SetPdu: warning: changing PDU type after adding OIDs."
				Debug "SNMP_Get_SetPdu: PDU type is global to the GET builder, not per OID."
				Debug "SNMP_Get_SetPdu: all OIDs in this builder will be executed with the last selected PDU type."
				Debug "SNMP_Get_SetPdu: create another GET builder if you need different request types."

			ElseIf pduType = #PDU_GETBULK And *get\maxRepetitions <> maxRepetitions
				Debug "SNMP_Get_SetPdu: warning: changing maxRepetitions after adding OIDs."
				Debug "SNMP_Get_SetPdu: maxRepetitions is global to the GETBULK builder."
				Debug "SNMP_Get_SetPdu: all OIDs in this builder will use the last maxRepetitions value."
			EndIf
		EndIf

		; Choose the protocol or type-specific branch.
		Select pduType

			Case #PDU_GET, #PDU_GETNEXT
				*get\pduType = pduType
				*get\maxRepetitions = 0
				; Return #True after successful completion.
				ProcedureReturn #True

			Case #PDU_GETBULK
				; Reject invalid length or failed-operation states.
				If maxRepetitions <= 0
					Debug "SNMP_Get_SetPdu: GETBULK requires maxRepetitions > 0"
					; Return #False for failed validation.
					ProcedureReturn #False
				EndIf
				*get\pduType = #PDU_GETBULK
				*get\maxRepetitions = maxRepetitions
				; Return #True after successful completion.
				ProcedureReturn #True

			Default
				Debug "SNMP_Get_SetPdu: unsupported PDU type " + Str(pduType)
				; Return #False for failed validation.
				ProcedureReturn #False

		EndSelect

	EndProcedure
	
	
	; SNMP_Get_Value: returns the decoded value for an OID.
	; It reads or updates SNMP_GetBuilder state, result maps, or last-error fields.
	; Inputs:
	; - getHandle.i: opaque GET builder handle.
	; - oid.s: dotted OID string.
	; Outputs: no output parameter.
	; Returns: stored value string for the OID, or empty string when missing or invalid.
	Procedure.s SNMP_Get_Value(getHandle.i, oid.s)
		Protected *get.SNMP_GetBuilder = getHandle
		; Validate required pointers, handles, and sizes before use.
		If *get = 0 Or oid = ""
			ProcedureReturn ""
		EndIf
		If FindMapElement(*get\results(), oid)
			ProcedureReturn *get\results()\value
		EndIf
		ProcedureReturn ""
	EndProcedure
	
	
	; SNMP_Get_ValueType: returns the ASN.1 type for an OID result.
	; It reads or updates SNMP_GetBuilder state, result maps, or last-error fields.
	; Inputs:
	; - getHandle.i: opaque GET builder handle.
	; - oid.s: dotted OID string.
	; Outputs: no output parameter.
	; Returns: ASN.1 type tag for the OID result, or -1 when missing or invalid.
	Procedure.i SNMP_Get_ValueType(getHandle.i, oid.s)

		Protected *get.SNMP_GetBuilder = getHandle
		; Validate required pointers, handles, and sizes before use.
		If *get = 0 Or oid = ""
			ProcedureReturn -1
		EndIf

		If FindMapElement(*get\results(), oid)
			ProcedureReturn *get\results()\asnType
		EndIf

		ProcedureReturn -1
	EndProcedure
	
	
	; SNMP_Get_ValueTypeString: returns the readable ASN.1 type for an OID result.
	; It reads or updates SNMP_GetBuilder state, result maps, or last-error fields.
	; Inputs:
	; - getHandle.i: opaque GET builder handle.
	; - oid.s: dotted OID string.
	; Outputs: no output parameter.
	; Returns: readable type string for the OID result, or empty string when missing or invalid.
	Procedure.s SNMP_Get_ValueTypeString(getHandle.i, oid.s)

		Protected *get.SNMP_GetBuilder = getHandle
		; Validate required pointers, handles, and sizes before use.
		If *get = 0 Or oid = ""
			ProcedureReturn ""
		EndIf

		If FindMapElement(*get\results(), oid)
			ProcedureReturn SNMP_ASNTypeToString(*get\results()\asnType)
		EndIf

		ProcedureReturn ""
	EndProcedure
	
	
	; SNMP_Get_ValueMibTypeString: returns the MIB-aware type for an OID result.
	; It reads or updates SNMP_GetBuilder state, result maps, or last-error fields.
	; Inputs:
	; - getHandle.i: opaque GET builder handle.
	; - oid.s: dotted OID string.
	; Outputs: no output parameter.
	; Returns: readable type string for the OID result, or empty string when missing or invalid.
	Procedure.s SNMP_Get_ValueMibTypeString(getHandle.i, oid.s)

		Protected *get.SNMP_GetBuilder = getHandle
		; Validate required pointers, handles, and sizes before use.
		If *get = 0 Or oid = ""
			ProcedureReturn ""
		EndIf

		If FindMapElement(*get\results(), oid)
			ProcedureReturn SNMP_MIBTypeToString(oid, *get\results()\asnType)
		EndIf

		ProcedureReturn ""
	EndProcedure
	
	
	; SNMP_Get_HasValue: checks whether a result exists for an OID.
	; It reads or updates SNMP_GetBuilder state, result maps, or last-error fields.
	; Inputs:
	; - getHandle.i: opaque GET builder handle.
	; - oid.s: dotted OID string.
	; Outputs: no output parameter.
	; Returns: #True when the result map contains the OID; #False otherwise.
	Procedure.i SNMP_Get_HasValue(getHandle.i, oid.s)
		Protected *get.SNMP_GetBuilder = getHandle
		; Validate required pointers, handles, and sizes before use.
		If *get = 0 Or oid = ""
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf
		ProcedureReturn FindMapElement(*get\results(), oid)
	EndProcedure
	
	
	; SNMP_Get_ResultCount: returns the number of stored results.
	; It reads or updates SNMP_GetBuilder state, result maps, or last-error fields.
	; Inputs:
	; - getHandle.i: opaque GET builder handle.
	; Outputs: no output parameter.
	; Returns: number of stored GET results, or 0 for an invalid handle.
	Procedure.i SNMP_Get_ResultCount(getHandle.i)
		Protected *get.SNMP_GetBuilder = getHandle
		If *get = 0
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf
		ProcedureReturn MapSize(*get\results())
	EndProcedure
	
	
	; SNMP_Get_ResultAt: returns the OID key at a result index.
	; It reads or updates SNMP_GetBuilder state, result maps, or last-error fields.
	; Inputs:
	; - getHandle.i: opaque GET builder handle.
	; - index.i: input value.
	; - *oid.String: pointer parameter.
	; - *value.String: pointer parameter.
	; Outputs: updates *oid.String, *value.String when used as output/in-out parameters.
	; Returns: OID string at the requested index, or empty string when index/handle is invalid.
	Procedure.i SNMP_Get_ResultAt(getHandle.i, index.i, *oid.String, *value.String)

		Protected *get.SNMP_GetBuilder = getHandle
		; Validate required pointers, handles, and sizes before use.
		If *get = 0 Or index < 0 Or index >= MapSize(*get\results())
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf

		Protected i = 0
		; Iterate over all elements in the collection.
		ForEach *get\results()
			If i = index
				*oid\s   = MapKey(*get\results())
				*value\s = *get\results()\value
				; Return #True after successful completion.
				ProcedureReturn #True
			EndIf
			i + 1
		Next

		; Return #False for failed validation.
		ProcedureReturn #False
	EndProcedure
	
	
	; SNMP_Get_IterateResults: calls a callback for every stored result.
	; It reads or updates SNMP_GetBuilder state, result maps, or last-error fields.
	; Inputs:
	; - getHandle.i: opaque GET builder handle.
	; - callback.SNMP_GetResultCallback: callback called for each result.
	; - userData.i: opaque user value passed to the callback.
	; Outputs: no output parameter.
	; Returns: #True when iteration was performed; #False when handle or callback is invalid.
	Procedure.i SNMP_Get_IterateResults(getHandle.i, callback.SNMP_GetResultCallback, userData.i = 0)

		Protected *get.SNMP_GetBuilder = getHandle
		; Validate required pointers, handles, and sizes before use.
		If *get = 0 Or callback = 0
			ProcedureReturn
		EndIf

		Protected result.s

		; Iterate over all elements in the collection.
		ForEach *get\results()
			result = callback(MapKey(*get\results()), *get\results()\value, userData)
		Next

	EndProcedure
	
	
	; SNMP_Get_GetLastError: returns the last SNMP error-status.
	; It reads or updates SNMP_GetBuilder state, result maps, or last-error fields.
	; Inputs:
	; - getHandle.i: opaque GET builder handle.
	; Outputs: no output parameter.
	; Returns: last SNMP error-status value, or 0 when none or handle invalid.
	Procedure.i SNMP_Get_GetLastError(getHandle.i)
		Protected *get.SNMP_GetBuilder = getHandle
		If *get = 0
			ProcedureReturn -1
		EndIf
		ProcedureReturn *get\lastErrorStatus
	EndProcedure
	
	
	; SNMP_Get_GetLastErrorString: returns a readable GET error message.
	; It reads or updates SNMP_GetBuilder state, result maps, or last-error fields.
	; Inputs:
	; - getHandle.i: opaque GET builder handle.
	; Outputs: no output parameter.
	; Returns: readable last error string, or "No error" when no error is recorded.
	Procedure.s SNMP_Get_GetLastErrorString(getHandle.i)
		ProcedureReturn SNMP_ErrorStatusToString(SNMP_Get_GetLastError(getHandle))
	EndProcedure
	
	
	; SNMP_Get_GetLastErrorOID: returns the OID associated with the last error-index.
	; It reads or updates SNMP_GetBuilder state, result maps, or last-error fields.
	; Inputs:
	; - getHandle.i: opaque GET builder handle.
	; Outputs: no output parameter.
	; Returns: stored last-error detail string, or empty string when none or handle invalid.
	Procedure.s SNMP_Get_GetLastErrorOID(getHandle.i)
		Protected *get.SNMP_GetBuilder = getHandle
		If *get = 0
			ProcedureReturn ""
		EndIf
		ProcedureReturn *get\lastErrorOID
	EndProcedure
	
	
	; SNMP_Get_GetLastSecurityError: returns the last security or transport error.
	; It reads or updates SNMP_GetBuilder state, result maps, or last-error fields.
	; Inputs:
	; - getHandle.i: opaque GET builder handle.
	; Outputs: no output parameter.
	; Returns: stored last-error detail string, or empty string when none or handle invalid.
	Procedure.s SNMP_Get_GetLastSecurityError(getHandle.i)
		Protected *get.SNMP_GetBuilder = getHandle
		If *get = 0
			ProcedureReturn ""
		EndIf
		ProcedureReturn *get\lastSecurityError
	EndProcedure
	
	
	; SNMP_Get_GetLastDecodeError: returns the last response decoding error.
	; It reads or updates SNMP_GetBuilder state, result maps, or last-error fields.
	; Inputs:
	; - getHandle.i: opaque GET builder handle.
	; Outputs: no output parameter.
	; Returns: stored last-error detail string, or empty string when none or handle invalid.
	Procedure.s SNMP_Get_GetLastDecodeError(getHandle.i)

		Protected *get.SNMP_GetBuilder = getHandle
		If *get = 0
			ProcedureReturn ""
		EndIf

		ProcedureReturn *get\lastDecodeError
	EndProcedure


	;-=== Public WALK builder API ===
	
	; SNMP_Walk_Create: allocates and initializes a WALK builder.
	; It reads or updates SNMP_WalkBuilder state, subtree results, callbacks, or last-error fields.
	; Inputs:
	; - session.i: opaque session handle.
	; Outputs: no output parameter.
	; Returns: WALK builder handle, or 0 when the session handle is invalid or allocation fails.
	Procedure.i SNMP_Walk_Create(session.i)

		Protected *sess.SNMPSession = session
		If *sess = 0
			Debug "SNMP_Walk_Create: invalid session"
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		; Allocate a new state object.
		Protected *w.SNMP_WalkBuilder = AllocateStructure(SNMP_WalkBuilder)
		If *w = 0
			Debug "SNMP_Walk_Create: allocation failed"
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		*w\session 				= session
		*w\baseOID 				= ""
		*w\useBulk 				= #False
		*w\maxRepetitions 	= 0
		*w\finished 			= #False
		*w\lastErrorStatus	= 0
		*w\lastErrorIndex 	= 0
		*w\lastErrorOID 		= ""
		*w\lastSecurityError = ""
		*w\lastDecodeError	= ""

		NewMap *w\results()

		ProcedureReturn *w
	EndProcedure
	
	
	; SNMP_Walk_SetBaseOID: sets the root OID traversed by the WALK.
	; It reads or updates SNMP_WalkBuilder state, subtree results, callbacks, or last-error fields.
	; Inputs:
	; - walkHandle.i: opaque WALK builder handle.
	; - baseOID.s: root OID used by WALK.
	; Outputs: no output parameter.
	; Returns: #True when the base OID is stored; #False for invalid handle or empty OID.
	Procedure.i SNMP_Walk_SetBaseOID(walkHandle.i, baseOID.s)

		Protected *w.SNMP_WalkBuilder = walkHandle

		If *w <> 0 And *w\baseOID <> "" And *w\baseOID <> baseOID
			Debug "SNMP_Walk_SetBaseOID: warning: this function does not add multiple base OIDs."
			Debug "SNMP_Walk_SetBaseOID: it replaces the previous base OID."
			Debug "SNMP_Walk_SetBaseOID: use separate WALK builders to walk multiple subtrees."
		EndIf

		If *w = 0
			Debug "SNMP_Walk_SetBaseOID: invalid WALK handle"
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf

		If baseOID = ""
			Debug "SNMP_Walk_SetBaseOID: empty base OID"
			ProcedureReturn #False
		EndIf

		*w\baseOID  = baseOID
		*w\finished = #False
		; Reset the map contents.
		ClearMap(*w\results())
		*w\lastSecurityError = ""

		; Return #True after successful completion.
		ProcedureReturn #True
	EndProcedure
	
	
	; SNMP_Walk_SetPdu: selects GETNEXT WALK or GETBULK BULKWALK mode.
	; It reads or updates SNMP_WalkBuilder state, subtree results, callbacks, or last-error fields.
	; Inputs:
	; - walkHandle.i: opaque WALK builder handle.
	; - pduType.i: public PDU type selected by the caller.
	; - maxRepetitions.i: GETBULK max-repetitions value.
	; Outputs: no output parameter.
	; Returns: #True when WALK/BULKWALK mode is accepted; #False for invalid handle or unsupported selector.
	Procedure.i SNMP_Walk_SetPdu(walkHandle.i, pduType.i, maxRepetitions.i = 0)

		Protected *w.SNMP_WalkBuilder = walkHandle

		If *w = 0
			Debug "SNMP_Walk_SetPdu: invalid WALK handle"
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf

		; Choose the protocol or type-specific branch.
		Select pduType

			Case #PDU_WALK
				If maxRepetitions <> 0
					Debug "SNMP_Walk_SetPdu: warning: maxRepetitions is ignored with #PDU_WALK."
					Debug "SNMP_Walk_SetPdu: use #PDU_BULKWALK if you want to use maxRepetitions."
				EndIf

				*w\useBulk = #False
				*w\maxRepetitions = 0
				; Return #True after successful completion.
				ProcedureReturn #True

			Case #PDU_BULKWALK
				; Reject invalid length or failed-operation states.
				If maxRepetitions <= 0
					Debug "SNMP_Walk_SetPdu: BULKWALK requires maxRepetitions > 0"
					; Return #False for failed validation.
					ProcedureReturn #False
				EndIf
				If maxRepetitions > #SNMP_BULK_SAFE_REPETITIONS
					Debug "SNMP_Walk_SetPdu: warning: high maxRepetitions may produce UDP responses larger than 2048 bytes."
					Debug "SNMP_Walk_SetPdu: PureBasic UDP receive limit may truncate large SNMP responses."
				EndIf
				*w\useBulk = #True
				*w\maxRepetitions = maxRepetitions
				; Return #True after successful completion.
				ProcedureReturn #True

			Default
				Debug "SNMP_Walk_SetPdu: unsupported PDU type " + Str(pduType)
				; Return #False for failed validation.
				ProcedureReturn #False

		EndSelect

	EndProcedure
	
	
	; SNMP_Walk_Clear: clears WALK results and errors.
	; It reads or updates SNMP_WalkBuilder state, subtree results, callbacks, or last-error fields.
	; Inputs:
	; - walkHandle.i: opaque WALK builder handle.
	; Outputs: no output parameter.
	; Returns: #True when results and errors are cleared; #False when the handle is invalid.
	Procedure.i SNMP_Walk_Clear(walkHandle.i)

		Protected *w.SNMP_WalkBuilder = walkHandle
		If *w = 0
			ProcedureReturn
		EndIf

		*w\baseOID = ""

		; Reset the map contents.
		ClearMap(*w\results())

		*w\finished = #False
		*w\lastErrorStatus = 0
		*w\lastErrorIndex = 0
		*w\lastErrorOID = ""
		*w\lastSecurityError = ""
		*w\lastDecodeError = ""

	EndProcedure
	
	
	; SNMP_Walk_Free: frees a WALK builder.
	; It reads or updates SNMP_WalkBuilder state, subtree results, callbacks, or last-error fields.
	; Inputs:
	; - walkHandle.i: opaque WALK builder handle.
	; Outputs: no output parameter.
	; Returns: #True when the builder is freed; #False when the handle is invalid.
	Procedure.i SNMP_Walk_Free(walkHandle.i)

		Protected *w.SNMP_WalkBuilder = walkHandle
		If *w = 0
			ProcedureReturn
		EndIf

		; Reset the map contents.
		ClearMap(*w\results())
		ClearStructure(*w, SNMP_WalkBuilder)
		FreeStructure(*w)

	EndProcedure
	
	
	; SNMP_Walk_IterateResults: calls a callback for every stored WALK result.
	; It reads or updates SNMP_WalkBuilder state, subtree results, callbacks, or last-error fields.
	; Inputs:
	; - walkHandle.i: opaque WALK builder handle.
	; - callback.SNMP_GetResultCallback: callback called for each result.
	; - userData.i: opaque user value passed to the callback.
	; Outputs: no output parameter.
	; Returns: #True when iteration was performed; #False when handle or callback is invalid.
	Procedure.i SNMP_Walk_IterateResults(walkHandle.i, callback.SNMP_GetResultCallback, userData.i = 0)

		Protected *w.SNMP_WalkBuilder = walkHandle
		; Validate required pointers, handles, and sizes before use.
		If *w = 0 Or callback = 0
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf

		Protected result.s

		; Iterate over all elements in the collection.
		ForEach *w\results()
			result = callback(MapKey(*w\results()), *w\results()\value, userData)
		Next

		; Return #True after successful completion.
		ProcedureReturn #True
	EndProcedure
	
	
	; SNMP_Walk_ExecuteInternal: runs the WALK loop until subtree end, error, or timeout.
	; It reads or updates SNMP_WalkBuilder state, subtree results, callbacks, or last-error fields.
	; Inputs:
	; - walkHandle.i: opaque WALK builder handle.
	; - callback.SNMP_GetResultCallback: callback called for each result.
	; - userData.i: opaque user value passed to the callback.
	; Outputs: no output parameter.
	; Returns: #True when the WALK finishes without recorded error; #False on timeout, decode, security, or SNMP error.
	Procedure.i SNMP_Walk_ExecuteInternal(walkHandle.i, callback.SNMP_GetResultCallback = 0, userData.i = 0)

		Protected *w.SNMP_WalkBuilder = walkHandle

		If *w = 0
			Debug "SNMP_Walk_Execute: invalid WALK handle"
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf

		If *w\baseOID = ""
			Debug "SNMP_Walk_Execute: no base OID defined"
			ProcedureReturn #False
		EndIf

		; Reset the map contents.
		ClearMap(*w\results())
		*w\finished = #False
		*w\lastErrorStatus = 0
		*w\lastErrorIndex = 0
		*w\lastErrorOID = ""
		*w\lastSecurityError = ""
		*w\lastDecodeError = ""

		Protected *tx.SNMPTransaction

		If *w\useBulk
			*tx = SNMP_BulkWalk_Start(*w\session, *w\baseOID, *w\maxRepetitions)
		Else
			*tx = SNMP_Walk_Start(*w\session, *w\baseOID)
		EndIf

		If *tx = 0
			*w\lastSecurityError = "Unable to start WALK transaction"
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf

		Protected *ctx.SNMPWalkContext = *tx\userPtr

		If *ctx
			*ctx\targetType = #WALK_TARGET_BUILDER
			*ctx\targetPtr  = *w
			*ctx\onResult   = callback
			*ctx\callbackUserData = userData
		EndIf

		; Continue until the parser or state reaches its stop condition.
		While SNMP_HasPendingTransactions(*w\session)
			SNMP_Poll()
			Delay(5)
		Wend

		SNMP_CleanupFinishedTx(*w\session)

		If *w\lastSecurityError <> "" Or *w\lastDecodeError <> "" Or *w\lastErrorStatus <> 0
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf

		If *w\finished = #False
			*w\lastSecurityError = "WALK ended without reaching subtree termination"
			ProcedureReturn #False
		EndIf

		; Return #True after successful completion.
		ProcedureReturn #True

	EndProcedure
	
	
	; SNMP_Walk_Execute: executes a WALK synchronously and stores results.
	; It reads or updates SNMP_WalkBuilder state, subtree results, callbacks, or last-error fields.
	; Inputs:
	; - walkHandle.i: opaque WALK builder handle.
	; Outputs: no output parameter.
	; Returns: #True when the WALK finishes without recorded error; #False on timeout, decode, security, or SNMP error.
	Procedure.i SNMP_Walk_Execute(walkHandle.i)
		ProcedureReturn SNMP_Walk_ExecuteInternal(walkHandle, 0, 0)
	EndProcedure
	
	
	; SNMP_Walk_ExecuteCallback: executes a WALK and calls a callback as results arrive.
	; It reads or updates SNMP_WalkBuilder state, subtree results, callbacks, or last-error fields.
	; Inputs:
	; - walkHandle.i: opaque WALK builder handle.
	; - callback.SNMP_GetResultCallback: callback called for each result.
	; - userData.i: opaque user value passed to the callback.
	; Outputs: no output parameter.
	; Returns: #True when the WALK finishes without recorded error; #False on timeout, decode, security, or SNMP error.
	Procedure.i SNMP_Walk_ExecuteCallback(walkHandle.i, callback.SNMP_GetResultCallback, userData.i = 0)
		If callback = 0
			Debug "SNMP_Walk_ExecuteCallback: callback is null"
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf

		ProcedureReturn SNMP_Walk_ExecuteInternal(walkHandle, callback, userData)
	EndProcedure
	
	
	; SNMP_Walk_GetValue: returns one WALK result value.
	; It reads or updates SNMP_WalkBuilder state, subtree results, callbacks, or last-error fields.
	; Inputs:
	; - walkHandle.i: opaque WALK builder handle.
	; - oid.s: dotted OID string.
	; Outputs: no output parameter.
	; Returns: stored WALK value string for the OID, or empty string when missing or invalid.
	Procedure.s SNMP_Walk_GetValue(walkHandle.i, oid.s)

		Protected *w.SNMP_WalkBuilder = walkHandle

		; Validate required pointers, handles, and sizes before use.
		If *w = 0 Or oid = ""
			ProcedureReturn ""
		EndIf

		If FindMapElement(*w\results(), oid)
			ProcedureReturn *w\results()\value
		EndIf

		ProcedureReturn ""
	EndProcedure
	
	
	; SNMP_Walk_HasValue: checks whether a WALK result exists for an OID.
	; It reads or updates SNMP_WalkBuilder state, subtree results, callbacks, or last-error fields.
	; Inputs:
	; - walkHandle.i: opaque WALK builder handle.
	; - oid.s: dotted OID string.
	; Outputs: no output parameter.
	; Returns: #True when the WALK result map contains the OID; #False otherwise.
	Procedure.i SNMP_Walk_HasValue(walkHandle.i, oid.s)

		Protected *w.SNMP_WalkBuilder = walkHandle
		; Validate required pointers, handles, and sizes before use.
		If *w = 0 Or oid = ""
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf

		ProcedureReturn FindMapElement(*w\results(), oid)
	EndProcedure
	
	
	; SNMP_Walk_GetResultCount: returns the number of WALK results.
	; It reads or updates SNMP_WalkBuilder state, subtree results, callbacks, or last-error fields.
	; Inputs:
	; - walkHandle.i: opaque WALK builder handle.
	; Outputs: no output parameter.
	; Returns: number of stored WALK results, or 0 for an invalid handle.
	Procedure.i SNMP_Walk_GetResultCount(walkHandle.i)

		Protected *w.SNMP_WalkBuilder = walkHandle
		If *w = 0
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		ProcedureReturn MapSize(*w\results())
	EndProcedure
	
	
	; SNMP_Walk_GetValueTypeString: returns the readable ASN.1 type for a WALK result.
	; It reads or updates SNMP_WalkBuilder state, subtree results, callbacks, or last-error fields.
	; Inputs:
	; - walkHandle.i: opaque WALK builder handle.
	; - oid.s: dotted OID string.
	; Outputs: no output parameter.
	; Returns: readable type string for the WALK result, or empty string when missing or invalid.
	Procedure.s SNMP_Walk_GetValueTypeString(walkHandle.i, oid.s)

		Protected *w.SNMP_WalkBuilder = walkHandle
		; Validate required pointers, handles, and sizes before use.
		If *w = 0 Or oid = ""
			ProcedureReturn ""
		EndIf

		If FindMapElement(*w\results(), oid)
			ProcedureReturn SNMP_ASNTypeToString(*w\results()\asnType)
		EndIf

		ProcedureReturn ""
	EndProcedure
	
	
	; SNMP_Walk_GetValueMibTypeString: returns the MIB-aware type for a WALK result.
	; It reads or updates SNMP_WalkBuilder state, subtree results, callbacks, or last-error fields.
	; Inputs:
	; - walkHandle.i: opaque WALK builder handle.
	; - oid.s: dotted OID string.
	; Outputs: no output parameter.
	; Returns: readable type string for the WALK result, or empty string when missing or invalid.
	Procedure.s SNMP_Walk_GetValueMibTypeString(walkHandle.i, oid.s)

		Protected *w.SNMP_WalkBuilder = walkHandle
		; Validate required pointers, handles, and sizes before use.
		If *w = 0 Or oid = ""
			ProcedureReturn ""
		EndIf

		If FindMapElement(*w\results(), oid)
			ProcedureReturn SNMP_MIBTypeToString(oid, *w\results()\asnType)
		EndIf

		ProcedureReturn ""
	EndProcedure
	
	
	; SNMP_Walk_ContextSetError: copies transaction errors into the WALK target.
	; It reads or updates SNMP_WalkBuilder state, subtree results, callbacks, or last-error fields.
	; Inputs:
	; - *ctx.SNMPWalkContext: WALK context attached to a transaction.
	; - *tx.SNMPTransaction: transaction state for one in-flight request.
	; Outputs: updates *ctx.SNMPWalkContext, *tx.SNMPTransaction when used as output/in-out parameters.
	; Returns: no meaningful return value; error fields are copied into the WALK target.
	Procedure.i SNMP_Walk_ContextSetError(*ctx.SNMPWalkContext, *tx.SNMPTransaction)

		; Validate required pointers, handles, and sizes before use.
		If *ctx = 0 Or *tx = 0
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf

		; Choose the protocol or type-specific branch.
		Select *ctx\targetType

			Case #WALK_TARGET_BUILDER

				Protected *w.SNMP_WalkBuilder = *ctx\targetPtr
				If *w = 0
					; Return #False for failed validation.
					ProcedureReturn #False
				EndIf

				If *tx\response\errorStatus <> 0
					*w\lastErrorStatus = *tx\response\errorStatus
					*w\lastErrorIndex  = *tx\response\errorIndex
					*w\lastErrorOID    = *ctx\currentOID
				Else
					*w\lastSecurityError = SNMP_TxError(*tx)
					If *tx\decodeError <> ""
						*w\lastDecodeError = *tx\decodeError
					EndIf
				EndIf

			Case #WALK_TARGET_SINK

				Protected *sink.SNMP_CollectSink = *ctx\targetPtr
				If *sink = 0
					ProcedureReturn #False
				EndIf

				If *tx\response\errorStatus <> 0
					*sink\lastErrorStatus = *tx\response\errorStatus
					*sink\lastErrorIndex  = *tx\response\errorIndex
					*sink\lastErrorOID    = *ctx\currentOID
				Else
					*sink\lastSecurityError = SNMP_TxError(*tx)
					If *tx\decodeError <> ""
						*sink\lastDecodeError = *tx\decodeError
					EndIf
				EndIf

		EndSelect

		; Return #True after successful completion.
		ProcedureReturn #True
	EndProcedure
	
	
	; SNMP_Walk_GetLastError: returns the last WALK SNMP error-status.
	; It reads or updates SNMP_WalkBuilder state, subtree results, callbacks, or last-error fields.
	; Inputs:
	; - walkHandle.i: opaque WALK builder handle.
	; Outputs: no output parameter.
	; Returns: last SNMP error-status value, or 0 when none or handle invalid.
	Procedure.i SNMP_Walk_GetLastError(walkHandle.i)
		Protected *w.SNMP_WalkBuilder = walkHandle
		If *w = 0
			ProcedureReturn -1
		EndIf

		ProcedureReturn *w\lastErrorStatus
	EndProcedure
	
	
	; SNMP_Walk_GetLastErrorString: returns a readable WALK error message.
	; It reads or updates SNMP_WalkBuilder state, subtree results, callbacks, or last-error fields.
	; Inputs:
	; - walkHandle.i: opaque WALK builder handle.
	; Outputs: no output parameter.
	; Returns: readable last error string, or "No error" when no error is recorded.
	Procedure.s SNMP_Walk_GetLastErrorString(walkHandle.i)
		Protected err = SNMP_Walk_GetLastError(walkHandle)
		ProcedureReturn SNMP_ErrorStatusToString(err)
	EndProcedure
	
	
	; SNMP_Walk_GetLastErrorOID: returns the OID associated with the last WALK error.
	; It reads or updates SNMP_WalkBuilder state, subtree results, callbacks, or last-error fields.
	; Inputs:
	; - walkHandle.i: opaque WALK builder handle.
	; Outputs: no output parameter.
	; Returns: stored last-error detail string, or empty string when none or handle invalid.
	Procedure.s SNMP_Walk_GetLastErrorOID(walkHandle.i)
		Protected *w.SNMP_WalkBuilder = walkHandle
		If *w = 0
			ProcedureReturn ""
		EndIf

		ProcedureReturn *w\lastErrorOID
	EndProcedure
	
	
	; SNMP_Walk_GetLastSecurityError: returns the last WALK security or transport error.
	; It reads or updates SNMP_WalkBuilder state, subtree results, callbacks, or last-error fields.
	; Inputs:
	; - walkHandle.i: opaque WALK builder handle.
	; Outputs: no output parameter.
	; Returns: stored last-error detail string, or empty string when none or handle invalid.
	Procedure.s SNMP_Walk_GetLastSecurityError(walkHandle.i)
		Protected *w.SNMP_WalkBuilder = walkHandle
		If *w = 0
			ProcedureReturn ""
		EndIf

		ProcedureReturn *w\lastSecurityError
	EndProcedure
	
	
	; SNMP_Walk_GetLastDecodeError: returns the last WALK decode/progression error.
	; It reads or updates SNMP_WalkBuilder state, subtree results, callbacks, or last-error fields.
	; Inputs:
	; - walkHandle.i: opaque WALK builder handle.
	; Outputs: no output parameter.
	; Returns: stored last-error detail string, or empty string when none or handle invalid.
	Procedure.s SNMP_Walk_GetLastDecodeError(walkHandle.i)
		Protected *w.SNMP_WalkBuilder = walkHandle
		If *w = 0
			ProcedureReturn ""
		EndIf

		ProcedureReturn *w\lastDecodeError
	EndProcedure


	;-=== Public SET builder API ===
	
	; SNMP_Set_Start: starts an asynchronous SET transaction from encoded VarBinds.
	; It reads or updates SNMP_SetBuilder items, execution state, or last-error fields.
	; Inputs:
	; - session.i: opaque session handle.
	; - Array items.SNMP_SetItem(1): input value.
	; Outputs: updates Array items.SNMP_SetItem(1) when used as output/in-out parameters.
	; Returns: transaction pointer/handle for the started SET request, or 0 on validation/build/send failure.
	Procedure.i SNMP_Set_Start(session.i, Array items.SNMP_SetItem(1))

		Protected *sess.SNMPSession = session
		Protected *tx.SNMPTransaction
		Protected *msg.ASN1Buffer
		Protected i

		If *sess = 0
			Debug "SNMP_Set_Start: invalid session"
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		If *sess\version <> #SNMP_VERSION_3
			Debug "SNMP_Set_Start: SET is only supported in SNMPv3"
			ProcedureReturn 0
		EndIf

		If ArraySize(items()) < 0
			Debug "SNMP_Set_Start: no items"
			ProcedureReturn 0
		EndIf

		; Process each item in sequence.
		For i = 0 To ArraySize(items())

			If items(i)\oid = ""
				Debug "SNMP_Set_Start: empty OID"
				; Return failure for the current path.
				ProcedureReturn 0
			EndIf

			; Choose the protocol or type-specific branch.
			Select items(i)\asnType
				Case #ASN_INTEGER, #ASN_OCTETSTRING, #ASN_OID, #ASN_IPADDRESS, #ASN_TIMETICKS, #ASN_COUNTER32, #ASN_GAUGE32, #ASN_COUNTER64, #ASN_NULL

				Default
					Debug "SNMP_Set_Start: unsupported ASN type " + Str(items(i)\asnType)
					; Return failure for the current path.
					ProcedureReturn 0
			EndSelect

		Next

		If *sess\version = #SNMP_VERSION_3 And *sess\engineID = ""
			If USM_EngineIdDiscovery(*sess) = 0
				Debug "SNMP_Set_Start: EngineID discovery failed"
				ProcedureReturn 0
			EndIf
		EndIf

		; Allocate a new state object.
		*tx = AllocateStructure(SNMPTransaction)
		If *tx = 0
			Debug "SNMP_Set_Start: unable to allocate transaction"
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		*tx\sess = *sess
		*tx\requestId   = *sess\nextRequestId
		*sess\nextRequestId + 1

		*tx\pduTag      = #PDU_SET
		*tx\state       = #TX_PENDING
		*tx\retriesLeft = *sess\defaultRetries
		*tx\timeoutMs   = *sess\defaultTimeoutMs
		*tx\sentAt      = ElapsedMilliseconds()
		*tx\nextSendAt  = *tx\sentAt
		*tx\retryCount  = 0

		*tx\msgId = *sess\nextMsgId
		*sess\nextMsgId + 1

		Dim vb.i(ArraySize(items()))

		; Process each item in sequence.
		For i = 0 To ArraySize(items())
			vb(i) = EncodeASN1_VarBind_FromSetItem(@items(i))
			If vb(i) = 0
				Debug "SNMP_Set_Start: failed to encode VarBind"
				SNMP_FreeTx(*tx)
				; Return failure for the current path.
				ProcedureReturn 0
			EndIf
		Next

		*msg = SNMPv3_BuildSetRequest(*sess, *tx, vb())
		If *msg = 0
			Debug "SNMP_Set_Start: SNMPv3_BuildSetRequest failed"
			SNMP_FreeTx(*tx)
			ProcedureReturn 0
		EndIf

		*tx\requestMsg     = *msg
		*tx\ownsRequestMsg = #True

		If SNMP_StartAsyncTx(*sess, *tx) = 0
			Debug "SNMP_Set_Start: SNMP_StartAsyncTx failed"
			SNMP_FreeTx(*tx)
			ProcedureReturn 0
		EndIf

		ProcedureReturn *tx
	EndProcedure
	
	
	; SNMP_Set_BuildItemsFromBuilder: encodes every SET builder item into VarBind buffers.
	; It reads or updates SNMP_SetBuilder items, execution state, or last-error fields.
	; Inputs:
	; - setHandle.i: opaque SET builder handle.
	; - Array items.SNMP_SetItem(1): input value.
	; Outputs: updates Array items.SNMP_SetItem(1) when used as output/in-out parameters.
	; Returns: #True when all SET items are encoded; #False when any item cannot be encoded.
	Procedure.i SNMP_Set_BuildItemsFromBuilder(setHandle.i, Array items.SNMP_SetItem(1))

		Protected *set.SNMP_SetBuilder = setHandle

		If *set = 0
			Debug "SNMP_Set_BuildItemsFromBuilder: invalid SET handle"
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		If ListSize(*set\items()) = 0
			Debug "SNMP_Set_BuildItemsFromBuilder: empty SET builder"
			ProcedureReturn 0
		EndIf

		Protected count = ListSize(*set\items()) - 1
		; Resize the response array for another value.
		ReDim items(count)

		Protected i = 0

		; Iterate over all elements in the collection.
		ForEach *set\items()

			If *set\items()\oid = ""
				Debug "SNMP_Set_BuildItemsFromBuilder: empty OID"
				; Return failure for the current path.
				ProcedureReturn 0
			EndIf

			items(i)\oid      = *set\items()\oid
			items(i)\asnType  = *set\items()\asnType
			items(i)\encoding = *set\items()\encoding
			items(i)\value    = *set\items()\value

			i + 1
		Next

		ProcedureReturn *set

	EndProcedure
	
	
	; SNMP_Set_Create: allocates and initializes a SET builder.
	; It reads or updates SNMP_SetBuilder items, execution state, or last-error fields.
	; Inputs:
	; - session.i: opaque session handle.
	; Outputs: no output parameter.
	; Returns: SET builder handle, or 0 when the session handle is invalid or allocation fails.
	Procedure.i SNMP_Set_Create(session.i)

		; Allocate a new state object.
		Protected *b.SNMP_SetBuilder = AllocateStructure(SNMP_SetBuilder)
		If *b = 0
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		*b\session = session
		NewList *b\items()

		ProcedureReturn *b
	EndProcedure
	
	
	; SNMP_Set_Add: adds one typed OID/value pair to a SET builder.
	; It reads or updates SNMP_SetBuilder items, execution state, or last-error fields.
	; Inputs:
	; - setHandle.i: opaque SET builder handle.
	; - oid.s: dotted OID string.
	; - valueType.i: public SNMP value type.
	; - value.s: string value provided by caller or returned by lookup.
	; Outputs: no output parameter.
	; Returns: #True when the SET item is appended; #False on invalid handle, OID, value type, or MIB metadata.
	Procedure.i SNMP_Set_Add(setHandle.i, oid.s, valueType.i, value.s)

		Protected *b.SNMP_SetBuilder = setHandle

		If *b = 0
			Debug "SNMP_Set_Add: invalid handle"
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf

		If oid = ""
			Debug "SNMP_Set_Add: empty OID"
			ProcedureReturn #False
		EndIf

		Protected asnType.i = SNMP_ValueTypeToASN(valueType)
		If asnType < 0
			Debug "SNMP_Set_Add: unsupported SNMP value type " + Str(valueType)
			ProcedureReturn #False
		EndIf

		Protected encoding.i
		If valueType = #SNMP_TYPE_HEXSTRING Or valueType = #SNMP_TYPE_OPAQUE
			encoding = #SNMP_ENCODING_HEX
		ElseIf valueType = #SNMP_TYPE_STRING
			encoding = #SNMP_ENCODING_TEXT
		EndIf

		AddElement(*b\items())
		*b\items()\oid = oid
		*b\items()\asnType = asnType
		*b\items()\encoding = encoding
		*b\items()\value = value

		; Return #True after successful completion.
		ProcedureReturn #True
	EndProcedure
	
	
	; SNMP_Set_AddAuto: adds one SET value after inferring its type from MIB metadata.
	; It reads or updates SNMP_SetBuilder items, execution state, or last-error fields.
	; Inputs:
	; - setHandle.i: opaque SET builder handle.
	; - oid.s: dotted OID string.
	; - value.s: string value provided by caller or returned by lookup.
	; Outputs: no output parameter.
	; Returns: #True when the SET item is appended; #False on invalid handle, OID, value type, or MIB metadata.
; 	Procedure.i SNMP_Set_AddAuto(setHandle.i, oid.s, value.s)
; 
; 		If Not g_MIB_Initialized
; 			Debug "SNMP_Set_AddAuto: MIB not initialized. Call SNMP_Mib_Init() first."
; 			; Return #False for failed validation.
; 			ProcedureReturn #False
; 		EndIf
; 
; 		Protected *set.SNMP_SetBuilder = setHandle
; 		If *set = 0
; 			Debug "SNMP_Set_AddAuto: invalid set handle"
; 			ProcedureReturn #False
; 		EndIf
; 
; 		If Not MIB_KnowsOID(oid)
; 			Debug "SNMP_Set_AddAuto: unknown OID " + oid
; 			ProcedureReturn #False
; 		EndIf
; 
; 		Protected *n.MIB_Node = MIB_GetNodeByOID(oid)
; 		If *n = 0
; 			Debug "SNMP_Set_AddAuto: MIB node not found"
; 			ProcedureReturn #False
; 		EndIf
; 
; 		If LCase(*n\access) <> "read-write" And LCase(*n\access) <> "read-create"
; 			Debug "SNMP_Set_AddAuto: OID not writable: " + oid
; 			ProcedureReturn #False
; 		EndIf
; 
; 		Protected asnType = *n\asnType
; 		; Reject invalid length or failed-operation states.
; 		If asnType <= 0
; 
; 			Debug "name="+*n\name
; 			Debug "textualConvention="+*n\textualConvention
; 			Debug "asnType="+*n\asnType
; 			Debug "SNMP_Set_AddAuto: unknown ASN type for " + oid
; 			; Return #False for failed validation.
; 			ProcedureReturn #False
; 		EndIf
; 
; 		Protected encodedValue.s = value
; 
; 		; Choose the protocol or type-specific branch.
; 		Select *n\textualConvention
; 
; 			Case "TruthValue"
; 				Select LCase(value)
; 					Case "true", "1", "yes", "on"
; 						encodedValue = "1"
; 					Case "false", "0", "no", "off"
; 						encodedValue = "2"
; 					Default
; 						Debug "SNMP_Set_AddAuto: invalid TruthValue " + value
; 						; Return #False for failed validation.
; 						ProcedureReturn #False
; 				EndSelect
; 
; 			Case "TimeTicks"
; 				If Val(value) < 0
; 					Debug "SNMP_Set_AddAuto: invalid TimeTicks value"
; 					ProcedureReturn #False
; 				EndIf
; 				encodedValue = value
; 
; 			Case "PhysAddress"
; 				ProcedureReturn SNMP_Set_Add(*set, oid, #SNMP_TYPE_HEXSTRING, value)
; 
; 			Case "DisplayString"
; 				encodedValue = value
; 
; 			Default
; 				encodedValue = value
; 
; 		EndSelect
; 
; 		Protected valueType = SNMP_ASNToValueType(asnType)
; 		If valueType < 0
; 			Debug "SNMP_Set_AddAuto: unable to convert ASN type to API type for " + oid
; 			ProcedureReturn #False
; 		EndIf
; 
; 		ProcedureReturn SNMP_Set_Add(*set, oid, valueType, encodedValue)
; 
; 	EndProcedure
	
	Procedure.i SNMP_Set_AddAuto(setHandle.i, oid.s, value.s)
		
		If Not g_MIB_Initialized
			Debug "SNMP_Set_AddAuto: MIB not initialized. Call SNMP_Mib_Init() first."
			ProcedureReturn #False
		EndIf
		
		Protected *set.SNMP_SetBuilder = setHandle
		If *set = 0
			Debug "SNMP_Set_AddAuto: invalid set handle"
			ProcedureReturn #False
		EndIf
		
		Protected resolvedOID.s = oid
		Protected suffix.s = ""
		Protected baseName.s = oid
		
		; Resolve symbolic scalar names such as "sysLocation.0" or "sysDescr.0".
		If Left(oid, 1) < "0" Or Left(oid, 1) > "9"
			
			If Right(oid, 2) = ".0"
				baseName = Left(oid, Len(oid) - 2)
				suffix = ".0"
			EndIf
			
			resolvedOID = MIB_NameToOID(baseName)
			
			If resolvedOID = ""
				Debug "SNMP_Set_AddAuto: unknown symbolic OID " + oid
				ProcedureReturn #False
			EndIf
			
			resolvedOID + suffix
		EndIf
		
		If Not MIB_KnowsOID(resolvedOID)
			Debug "SNMP_Set_AddAuto: unknown OID " + resolvedOID
			ProcedureReturn #False
		EndIf
		
		Protected *n.MIB_Node = MIB_GetNodeByOID(resolvedOID)
		If *n = 0
			Debug "SNMP_Set_AddAuto: MIB node not found"
			ProcedureReturn #False
		EndIf
		
		If LCase(*n\access) <> "read-write" And LCase(*n\access) <> "read-create"
			Debug "SNMP_Set_AddAuto: OID not writable: " + resolvedOID
			ProcedureReturn #False
		EndIf
		
		Protected asnType = *n\asnType
		; Reject invalid length or failed-operation states.
		If asnType <= 0
			Debug "name=" + *n\name
			Debug "textualConvention=" + *n\textualConvention
			Debug "asnType=" + *n\asnType
			Debug "SNMP_Set_AddAuto: unknown ASN type for " + resolvedOID
			ProcedureReturn #False
		EndIf
		
		Protected encodedValue.s = value
		; Choose the protocol or type-specific branch.
		Select *n\textualConvention
				
			Case "TruthValue"
				Select LCase(value)
					Case "true", "1", "yes", "on"
						encodedValue = "1"
					Case "false", "0", "no", "off"
						encodedValue = "2"
					Default
						Debug "SNMP_Set_AddAuto: invalid TruthValue " + value
						ProcedureReturn #False
				EndSelect
				
			Case "TimeTicks"
				If Val(value) < 0
					Debug "SNMP_Set_AddAuto: invalid TimeTicks value"
					ProcedureReturn #False
				EndIf
				encodedValue = value
				
			Case "PhysAddress"
				ProcedureReturn SNMP_Set_Add(*set, resolvedOID, #SNMP_TYPE_HEXSTRING, value)
				
			Case "DisplayString"
				encodedValue = value
				
			Default
				encodedValue = value
				
		EndSelect
		
		Protected valueType = SNMP_ASNToValueType(asnType)
		If valueType < 0
			Debug "SNMP_Set_AddAuto: unable to convert ASN type to API type for " + resolvedOID
			ProcedureReturn #False
		EndIf
		
		ProcedureReturn SNMP_Set_Add(*set, resolvedOID, valueType, encodedValue)
		
	EndProcedure	
	
	; SNMP_Set_Execute: executes the SET builder synchronously and records errors.
	; It reads or updates SNMP_SetBuilder items, execution state, or last-error fields.
	; Inputs:
	; - setHandle.i: opaque SET builder handle.
	; Outputs: no output parameter.
	; Returns: #True when SET completes without SNMP error; #False on timeout, security, decode, or SNMP error.
	Procedure.i SNMP_Set_Execute(setHandle.i)
		Protected Dim items.SNMP_SetItem(0)

		Protected *set.SNMP_SetBuilder = SNMP_Set_BuildItemsFromBuilder(setHandle, items())
		If *set = 0
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf

		*set\lastErrorStatus   = 0
		*set\lastErrorIndex    = 0
		*set\lastErrorOID		  = ""
		*set\lastSecurityError = ""

		Protected *tx.SNMPTransaction = SNMP_Set_Start(*set\session, items())
		If *tx = 0
			ProcedureReturn #False
		EndIf

		; Continue until the parser or state reaches its stop condition.
		While SNMP_HasPendingTransactions(*set\session)
			SNMP_Poll()
			Delay(5)
		Wend

		If *tx\state = #TX_DONE And *tx\response\errorStatus = 0
			SNMP_CleanupFinishedTx(*set\session)
			; Return #True after successful completion.
			ProcedureReturn #True
		EndIf

		*set\lastErrorStatus   = 0
		*set\lastErrorIndex    = 0
		*set\lastErrorOID      = ""
		*set\lastSecurityError = ""

		If *tx\state = #TX_DONE
			*set\lastErrorStatus = *tx\response\errorStatus
			*set\lastErrorIndex  = *tx\response\errorIndex

			If *tx\response\errorIndex > 0 And *tx\response\errorIndex <= ListSize(*set\items())
				SelectElement(*set\items(), *tx\response\errorIndex - 1)
				*set\lastErrorOID = *set\items()\oid
			EndIf
		Else
			*set\lastSecurityError = SNMP_TxError(*tx)
		EndIf

		SNMP_CleanupFinishedTx(*set\session)
		; Return #False for failed validation.
		ProcedureReturn #False
	EndProcedure
	
	
	; SNMP_Set_Clear: clears SET items and errors.
	; It reads or updates SNMP_SetBuilder items, execution state, or last-error fields.
	; Inputs:
	; - setHandle.i: opaque SET builder handle.
	; Outputs: no output parameter.
	; Returns: #True when items and errors are cleared; #False when the handle is invalid.
	Procedure.i SNMP_Set_Clear(setHandle.i)
		Protected *set.SNMP_SetBuilder = setHandle
		If *set
			; Reset the list contents.
			ClearList(*set\items())
		EndIf
	EndProcedure
	
	
	; SNMP_Set_Free: frees a SET builder.
	; It reads or updates SNMP_SetBuilder items, execution state, or last-error fields.
	; Inputs:
	; - setHandle.i: opaque SET builder handle.
	; Outputs: no output parameter.
	; Returns: #True when the builder is freed; #False when the handle is invalid.
	Procedure.i SNMP_Set_Free(setHandle.i)

		Protected *setbuilder.SNMP_SetBuilder = setHandle
		If *setbuilder
			; Reset the list contents.
			ClearList(*setbuilder\items())
			FreeStructure(*setbuilder)
		EndIf
	EndProcedure
	
	
	; SNMP_Set_GetLastSecurityError: returns the last SET security or transport error.
	; It reads or updates SNMP_SetBuilder items, execution state, or last-error fields.
	; Inputs:
	; - set.i: input value.
	; Outputs: no output parameter.
	; Returns: stored last-error detail string, or empty string when none or handle invalid.
	Procedure.s SNMP_Set_GetLastSecurityError(set.i)

		Protected *set.SNMP_SetBuilder = set
		If *set = 0
			ProcedureReturn ""
		EndIf

		ProcedureReturn *set\lastSecurityError
	EndProcedure
	
	
	; SNMP_Set_GetLastError: returns the last SET SNMP error-status.
	; It reads or updates SNMP_SetBuilder items, execution state, or last-error fields.
	; Inputs:
	; - set.i: input value.
	; Outputs: no output parameter.
	; Returns: last SNMP error-status value, or 0 when none or handle invalid.
	Procedure.i SNMP_Set_GetLastError(set.i)

		Protected *set.SNMP_SetBuilder = set
		If *set = 0
			ProcedureReturn -1
		EndIf

		ProcedureReturn *set\lastErrorStatus
	EndProcedure
	
	
	; SNMP_Set_GetLastErrorString: returns a readable SET error message.
	; It reads or updates SNMP_SetBuilder items, execution state, or last-error fields.
	; Inputs:
	; - set.i: input value.
	; Outputs: no output parameter.
	; Returns: readable last error string, or "No error" when no error is recorded.
	Procedure.s SNMP_Set_GetLastErrorString(set.i)

		Protected err = SNMP_Set_GetLastError(set)

		; Choose the protocol or type-specific branch.
		Select err
			Case 0  : ProcedureReturn "noError"
			Case 1  : ProcedureReturn "tooBig"
			Case 2  : ProcedureReturn "noSuchName"
			Case 3  : ProcedureReturn "badValue"
			Case 4  : ProcedureReturn "readOnly"
			Case 5  : ProcedureReturn "genErr"
			Case 6  : ProcedureReturn "noAccess"
			Case 7  : ProcedureReturn "wrongType"
			Case 8  : ProcedureReturn "wrongValue"
			Case 9  : ProcedureReturn "notWritable"
			Case 10 : ProcedureReturn "inconsistentValue"
			Case 11 : ProcedureReturn "resourceUnavailable"
			Case 12 : ProcedureReturn "commitFailed"
			Case 13 : ProcedureReturn "undoFailed"
			Case 14 : ProcedureReturn "authorizationError"
			Case 15 : ProcedureReturn "notCreatable"
			Case 16 : ProcedureReturn "inconsistentName"
		EndSelect

		ProcedureReturn "unknownError(" + Str(err) + ")"
	EndProcedure
	
	
	; SNMP_Set_GetLastErrorOID: returns the SET OID associated with the last error-index.
	; It reads or updates SNMP_SetBuilder items, execution state, or last-error fields.
	; Inputs:
	; - set.i: input value.
	; Outputs: no output parameter.
	; Returns: stored last-error detail string, or empty string when none or handle invalid.
	Procedure.s SNMP_Set_GetLastErrorOID(set.i)

		Protected *set.SNMP_SetBuilder = set
		If *set = 0
			ProcedureReturn ""
		EndIf

		ProcedureReturn *set\lastErrorOID
	EndProcedure


	;-=== Public Multi-request API ===
	
	; SNMP_MultiReq_CollectTypeToPdu: converts a MultiReq collection type to a wire-level PDU tag.
	; It creates, starts, collects, copies, or frees grouped SNMP request work items.
	; Inputs:
	; - collectType.i: input value.
	; Outputs: no output parameter.
	; Returns: wire-level PDU tag for the collection type, or 0 when the type has no direct PDU.
	Procedure.i SNMP_MultiReq_CollectTypeToPdu(collectType.i)

		; Choose the protocol or type-specific branch.
		Select collectType

			Case #SNMP_COLLECT_GET
				ProcedureReturn #PDU_GET

			Case #SNMP_COLLECT_GETNEXT
				ProcedureReturn #PDU_GETNEXT

			Case #SNMP_COLLECT_GETBULK
				ProcedureReturn #PDU_GETBULK

			Case #SNMP_COLLECT_WALK
				ProcedureReturn #PDU_WALK

			Case #SNMP_COLLECT_BULKWALK
				ProcedureReturn #PDU_BULKWALK

			Case #SNMP_COLLECT_SET
				ProcedureReturn #PDU_SET

		EndSelect

		; Return failure for the current path.
		ProcedureReturn 0

	EndProcedure
	
	
	; SNMP_MultiReq_AddSet: adds an existing SET builder as a MultiReq work item.
	; It creates, starts, collects, copies, or frees grouped SNMP request work items.
	; Inputs:
	; - mrHandle.i: opaque MultiReq handle.
	; - setHandle.i: opaque SET builder handle.
	; Outputs: no output parameter.
	; Returns: #True when the request is added; #False on invalid handle, session, PDU type, OID, or SET builder.
	Procedure.i SNMP_MultiReq_AddSet(mrHandle.i, setHandle.i)

		Protected *mr.SNMP_MultiRequest = mrHandle
		Protected *setbuilder.SNMP_SetBuilder = setHandle

		; Validate required pointers, handles, and sizes before use.
		If *mr = 0 Or *setbuilder = 0
			Debug "SNMP_MultiReq_AddSet: invalid handle"
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf

		AddElement(*mr\requests())
		*mr\requests()\session     = *setbuilder\session
		*mr\requests()\collectType = #SNMP_COLLECT_SET
		*mr\requests()\setBuilder  = *setbuilder
		*mr\requests()\oid 		 	= ""

		If SNMP_OpenUDPIfNeeded(*setbuilder\session) = 0
			Debug "SNMP_MultiReq_AddSet: UDP open failed"
			ProcedureReturn #False
		EndIf

		; Return #True after successful completion.
		ProcedureReturn #True
	EndProcedure
	
	
	; SNMP_MultiReq_Create: allocates an empty MultiReq object.
	; It creates, starts, collects, copies, or frees grouped SNMP request work items.
	; Inputs: none.
	; Outputs: no output parameter.
	; Returns: MultiReq handle, or 0 on allocation failure.
	Procedure.i SNMP_MultiReq_Create()
		; Allocate a new state object.
		Protected *mr.SNMP_MultiRequest = AllocateStructure(SNMP_MultiRequest)
		If *mr
			NewList *mr\requests()
		EndIf
		ProcedureReturn *mr
	EndProcedure
	
	
	; SNMP_MultiReq_Free: frees a MultiReq object and clears its request list.
	; It creates, starts, collects, copies, or frees grouped SNMP request work items.
	; Inputs:
	; - mrHandle.i: opaque MultiReq handle.
	; Outputs: no output parameter.
	; Returns: #True when the MultiReq object is freed; #False when the handle is invalid.
	Procedure.i SNMP_MultiReq_Free(mrHandle.i)
		Protected *mr.SNMP_MultiRequest = mrHandle
		If *mr
			; Reset the list contents.
			ClearList(*mr\requests())
			FreeStructure(*mr)
		EndIf
	EndProcedure
	
	
	; SNMP_MultiReq_AddRequest: adds one GET/GETNEXT/GETBULK/WALK/BULKWALK request.
	; It creates, starts, collects, copies, or frees grouped SNMP request work items.
	; Inputs:
	; - mrHandle.i: opaque MultiReq handle.
	; - session.i: opaque session handle.
	; - PduType.i: input value.
	; - oid.s: dotted OID string.
	; - maxRepetitions.i: GETBULK max-repetitions value.
	; Outputs: no output parameter.
	; Returns: #True when the request is added; #False on invalid handle, session, PDU type, OID, or SET builder.
	Procedure.i SNMP_MultiReq_AddRequest(mrHandle.i, session.i, PduType.i, oid.s, maxRepetitions.i = 0)
		Protected *mr.SNMP_MultiRequest = mrHandle
		If *mr = 0
			Debug "SNMP_MultiReq_AddRequest : *mr = 0"
			ProcedureReturn
		EndIf
		Protected *sess.SNMPSession = session
		If *sess = 0
			Debug "SNMP_MultiReq_AddRequest : *sess = 0"
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf

		Protected collectType.i
		Protected effectiveMaxRep.i = 0

		; Choose the protocol or type-specific branch.
		Select PduType
			Case #PDU_GET
				collectType = #SNMP_COLLECT_GET

			Case #PDU_GETNEXT
				collectType = #SNMP_COLLECT_GETNEXT

			Case #PDU_GETBULK
				; Reject invalid length or failed-operation states.
				If maxRepetitions <= 0
					Debug "SNMP_MultiReq_AddRequest: GETBULK requires maxRepetitions > 0"
					; Return #False for failed validation.
					ProcedureReturn #False
				EndIf
				If maxRepetitions > #SNMP_BULK_SAFE_REPETITIONS
					Debug "SNMP_MultiReq_AddRequest: warning: high maxRepetitions may produce UDP responses larger than 2048 bytes."
					Debug "SNMP_MultiReq_AddRequest: PureBasic UDP receive limit may truncate large SNMP responses."
				EndIf
				collectType = #SNMP_COLLECT_GETBULK
				effectiveMaxRep = maxRepetitions

			Case #PDU_WALK
				collectType = #SNMP_COLLECT_WALK

			Case #PDU_BULKWALK
				; Reject invalid length or failed-operation states.
				If maxRepetitions <= 0
					Debug "SNMP_MultiReq_AddRequest: BULKWALK requires maxRepetitions > 0"
					; Return #False for failed validation.
					ProcedureReturn #False
				EndIf
				If maxRepetitions > #SNMP_BULK_SAFE_REPETITIONS
					Debug "SNMP_MultiReq_AddRequest: warning: high maxRepetitions may produce UDP responses larger than 2048 bytes."
					Debug "SNMP_MultiReq_AddRequest: PureBasic UDP receive limit may truncate large SNMP responses."
				EndIf
				collectType = #SNMP_COLLECT_BULKWALK
				effectiveMaxRep = maxRepetitions

			Case #PDU_SET
				Debug "SNMP_MultiReq_AddRequest: SET request must use SNMP_MultiReq_AddSet()."
				Debug "SNMP_MultiReq_AddRequest: create a SET builder with SNMP_Set_Create()/SNMP_Set_Add(), then call SNMP_MultiReq_AddSet()."
				ProcedureReturn #False

			Default
				Debug "SNMP_MultiReq_AddRequest: unsupported PDU type " + Str(PduType)
				ProcedureReturn #False
		EndSelect

		AddElement(*mr\requests())
		*mr\requests()\session = session
		*mr\requests()\oid = oid
		*mr\requests()\collectType = collectType
		*mr\requests()\maxRepetitions = effectiveMaxRep

		If SNMP_OpenUDPIfNeeded(*sess) = 0
			Debug "SNMP_MultiReq_AddRequest: UDP open failed"
			ProcedureReturn #False
		EndIf

	EndProcedure
	
	
	; SNMP_MultiReq_StartOne: starts one queued MultiReq work item.
	; It creates, starts, collects, copies, or frees grouped SNMP request work items.
	; Inputs:
	; - *req.SNMP_CollectParams: pointer parameter.
	; - *sink.SNMP_CollectSink: pointer parameter.
	; Outputs: updates *req.SNMP_CollectParams, *sink.SNMP_CollectSink when used as output/in-out parameters.
	; Returns: #True when the queued request starts; #False on validation, build, or send failure.
	Procedure.i SNMP_MultiReq_StartOne(*req.SNMP_CollectParams, *sink.SNMP_CollectSink)

		If *req = 0
			; Return failure for the current path.
			ProcedureReturn 0
		EndIf

		Protected *tx.SNMPTransaction
		Protected *ctx.SNMPWalkContext
		Protected *set.SNMP_SetBuilder
		Protected Dim oids.s(0)

		If *sink
			; Reset the map contents.
			ClearMap(*sink\results())
			*sink\lastErrorStatus   = 0
			*sink\lastErrorIndex    = 0
			*sink\lastErrorOID      = ""
			*sink\lastSecurityError = ""
			*sink\lastDecodeError   = ""
		EndIf

		; Choose the protocol or type-specific branch.
		Select *req\collectType

			Case #SNMP_COLLECT_GET
				oids(0) = *req\oid
				*tx = SNMP_Get_Start(*req\session, oids())

			Case #SNMP_COLLECT_GETNEXT
				oids(0) = *req\oid
				*tx = SNMP_GetNext_Start(*req\session, oids())

			Case #SNMP_COLLECT_GETBULK
				oids(0) = *req\oid
				*tx = SNMP_GetBulk_Start(*req\session, oids(), *req\maxRepetitions)

			Case #SNMP_COLLECT_WALK
				*tx = SNMP_Walk_Start(*req\session, *req\oid)
				If *tx And *sink
					*ctx = *tx\userPtr
					If *ctx
						*ctx\targetType = #WALK_TARGET_SINK
						*ctx\targetPtr  = *sink
						*ctx\onResult   = 0
					EndIf
				EndIf

			Case #SNMP_COLLECT_BULKWALK
				*tx = SNMP_BulkWalk_Start(*req\session, *req\oid, *req\maxRepetitions)
				If *tx And *sink
					*ctx = *tx\userPtr
					If *ctx
						*ctx\targetType = #WALK_TARGET_SINK
						*ctx\targetPtr  = *sink
						*ctx\onResult   = 0
					EndIf
				EndIf

			Case #SNMP_COLLECT_SET
				Protected Dim items.SNMP_SetItem(0)

				*set = SNMP_Set_BuildItemsFromBuilder(*req\setBuilder, items())
				If *set = 0
					; Return failure for the current path.
					ProcedureReturn 0
				EndIf

				*tx = SNMP_Set_Start(*set\session, items())

			Default
				ProcedureReturn 0

		EndSelect

		*req\tx = *tx
		ProcedureReturn *tx

	EndProcedure
	
	
	; SNMP_MultiReq_CopyTxResult: copies a completed transaction into one collect result.
	; It creates, starts, collects, copies, or frees grouped SNMP request work items.
	; Inputs:
	; - *tx.SNMPTransaction: transaction state for one in-flight request.
	; - *res.SNMP_CollectResult: pointer parameter.
	; Outputs: updates *tx.SNMPTransaction, *res.SNMP_CollectResult when used as output/in-out parameters.
	; Returns: no meaningful return value; the destination result structure is updated in place.
	Procedure.i SNMP_MultiReq_CopyTxResult(*tx.SNMPTransaction, *res.SNMP_CollectResult)

		If *res = 0
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf

		If *tx = 0
			*res\lastSecurityError = "Unable to start transaction"
			*res\success = #False
			*res\lastErrorString = *res\lastSecurityError
			ProcedureReturn #False
		EndIf

		*res\lastDecodeError = *tx\decodeError

		If *tx\state = #TX_DONE

			If *tx\response\errorStatus = 0
				Protected j
				; Process each item in sequence.
				For j = 0 To ArraySize(*tx\response\values())
					*res\values(*tx\response\values(j)\oid)\value   = *tx\response\values(j)\value
					*res\values(*tx\response\values(j)\oid)\asnType = *tx\response\values(j)\asnType
				Next
				*res\success = #True
				*res\lastErrorString = ""

				; Return #True after successful completion.
				ProcedureReturn #True
			Else
				*res\lastErrorStatus = *tx\response\errorStatus
				*res\lastErrorIndex  = *tx\response\errorIndex
				*res\success = #False
				*res\lastErrorString = SNMP_ErrorStatusToString(*tx\response\errorStatus)

				; Return #False for failed validation.
				ProcedureReturn #False
			EndIf

		Else
			*res\success = #False
			*res\lastSecurityError = SNMP_TxError(*tx)

			If *tx\decodeError <> ""
				*res\lastDecodeError = *tx\decodeError
				*res\lastErrorString = *tx\decodeError
			Else
				*res\lastErrorString = *res\lastSecurityError
			EndIf

			ProcedureReturn #False
		EndIf

	EndProcedure
	
	
	; SNMP_MultiReq_CopyResult: copies one request final state into the caller result array.
	; It creates, starts, collects, copies, or frees grouped SNMP request work items.
	; Inputs:
	; - *req.SNMP_CollectParams: pointer parameter.
	; - *sink.SNMP_CollectSink: pointer parameter.
	; - *res.SNMP_CollectResult: pointer parameter.
	; - requestIndex.i: input value.
	; Outputs: updates *req.SNMP_CollectParams, *sink.SNMP_CollectSink, *res.SNMP_CollectResult when used as output/in-out parameters.
	; Returns: no meaningful return value; the destination result structure is updated in place.
	Procedure.i SNMP_MultiReq_CopyResult(*req.SNMP_CollectParams, *sink.SNMP_CollectSink, *res.SNMP_CollectResult, requestIndex.i)

		; Validate required pointers, handles, and sizes before use.
		If *req = 0 Or *res = 0
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf

		; Reset the map contents.
		ClearMap(*res\values())
		*res\session 			  = *req\session
		*res\success 			  = #True
		*res\lastErrorStatus   = 0
		*res\lastErrorIndex 	  = 0
		*res\lastErrorOID 	  = ""
		*res\lastSecurityError = ""
		*res\lastDecodeError   = ""
		*res\lastErrorString   = ""
		*res\requestOID 		  = *req\oid
		*res\pduType			  = SNMP_MultiReq_CollectTypeToPdu(*req\collectType)
		*res\requestIndex 	  = requestIndex

		; Choose the protocol or type-specific branch.
		Select *req\collectType

			Case #SNMP_COLLECT_GET, #SNMP_COLLECT_GETNEXT, #SNMP_COLLECT_GETBULK, #SNMP_COLLECT_SET
				ProcedureReturn SNMP_MultiReq_CopyTxResult(*req\tx, *res)

			Case #SNMP_COLLECT_WALK, #SNMP_COLLECT_BULKWALK

				If *sink = 0
					*res\success = #False
					*res\lastSecurityError = "Invalid WALK result sink"
					*res\lastErrorString   = *res\lastSecurityError
					; Return #False for failed validation.
					ProcedureReturn #False
				EndIf

				; Iterate over all elements in the collection.
				ForEach *sink\results()
					*res\values(MapKey(*sink\results()))\value   = *sink\results()\value
					*res\values(MapKey(*sink\results()))\asnType = *sink\results()\asnType
				Next

				*res\lastErrorStatus   = *sink\lastErrorStatus
				*res\lastErrorIndex    = *sink\lastErrorIndex
				*res\lastErrorOID      = *sink\lastErrorOID
				*res\lastSecurityError = *sink\lastSecurityError
				*res\lastDecodeError   = *sink\lastDecodeError

				If *sink\lastDecodeError <> ""
					*res\success = #False
					*res\lastErrorString = *sink\lastDecodeError
				ElseIf *sink\lastSecurityError <> ""
					*res\success = #False
					*res\lastErrorString = *sink\lastSecurityError
				ElseIf *sink\lastErrorStatus <> 0
					*res\success = #False
					*res\lastErrorString = SNMP_ErrorStatusToString(*sink\lastErrorStatus)
				Else
					*res\success = #True
					*res\lastErrorString = ""
				EndIf

				ProcedureReturn *res\success

		EndSelect

		*res\success = #False
		*res\lastSecurityError = "Unsupported multi-request collect type"
		*res\lastErrorString = *res\lastSecurityError

		; Return #False for failed validation.
		ProcedureReturn #False

	EndProcedure
	
	
	; SNMP_MultiReq_Execute: starts all queued requests, polls until done or timeout, and copies results.
	; It creates, starts, collects, copies, or frees grouped SNMP request work items.
	; Inputs:
	; - mrHandle.i: opaque MultiReq handle.
	; - Array results.SNMP_CollectResult(1): output result array.
	; - globalTimeOut.i: maximum execution time in milliseconds.
	; Outputs: updates Array results.SNMP_CollectResult(1) when used as output/in-out parameters.
	; Returns: number of result entries written, or 0 when the MultiReq handle is invalid or no request can be started.
	Procedure.i SNMP_MultiReq_Execute(mrHandle.i, Array results.SNMP_CollectResult(1), globalTimeOut.i = 10000)

		Protected *mr.SNMP_MultiRequest = mrHandle
		; Validate required pointers, handles, and sizes before use.
		If *mr = 0 Or ListSize(*mr\requests()) = 0
			Debug "SNMP_MultiReq_Execute: empty request list"
			; Return #False for failed validation.
			ProcedureReturn #False
		EndIf

		Protected count = ListSize(*mr\requests()) - 1
		; Resize the response array for another value.
		ReDim results(count)

		Dim sinks.SNMP_CollectSink(count)


		Protected i = 0
		Protected *tx.SNMPTransaction

		; Iterate over all elements in the collection.
		ForEach *mr\requests()
			results(i)\requestIndex = i
			results(i)\session      = *mr\requests()\session
			results(i)\requestOID   = *mr\requests()\oid
			results(i)\pduType      = SNMP_MultiReq_CollectTypeToPdu(*mr\requests()\collectType)
			results(i)\session	   = *mr\requests()\session

			; Reset the map contents.
			ClearMap(results(i)\values())

			*tx = SNMP_MultiReq_StartOne(@*mr\requests(), @sinks(i))

			If *tx = 0
				results(i)\lastSecurityError = "Unable to start transaction"
				results(i)\success = #False
				results(i)\lastErrorString = results(i)\lastSecurityError
			Else
				*mr\requests()\tx = *tx
			EndIf

			i + 1
		Next

		Protected running
		Protected start.q = ElapsedMilliseconds()

		; Run the loop until the Until condition becomes true.
		Repeat
			running = #False

			; Process each item in sequence.
			For i = 0 To count
				If SNMP_HasPendingTransactions(results(i)\session)
					running = #True
					Break
				EndIf
			Next

			If running
				SNMP_Poll()
				Delay(1)
			EndIf

			If ElapsedMilliseconds() - start > globalTimeOut
				Debug "SNMP_MultiReq_Execute: timeout"
				Break
			EndIf

		Until running = #False

		i = 0

		; Iterate over all elements in the collection.
		ForEach *mr\requests()
			SNMP_MultiReq_CopyResult(@*mr\requests(), @sinks(i), @results(i), i)
			i + 1
		Next

		ForEach *mr\requests()
			SNMP_CleanupFinishedTx(*mr\requests()\session)
		Next

		; Return #True after successful completion.
		ProcedureReturn #True

	EndProcedure


EndModule

; IDE Options = PureBasic 6.30 (Windows - x64)
; CursorPosition = 8
; Folding = JAAAAAAAg8t-PAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAw-BAAAAEAAAAAAAg4-8-0-8-P9-PAAAAAAQCBAkrqqqK2AA-vvfEADAAAAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA5-fAAAAAAAAAAA5
; EnableXP
; DPIAware
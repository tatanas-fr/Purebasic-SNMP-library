EnableExplicit

; Load the SNMP library and expose its public API in the current namespace.
IncludeFile "SNMP_Lib.pbi"
UseModule SNMP

; Optionnal : Initialize the MIB engine before loading additional MIB files.
Mib_Init()

; Optionnal : Load common MIB files used to resolve OID names, types, and textual conventions.
Mib_Load("IF-MIB.mib")
Mib_Load("IP-MIB.mib")
Mib_Load("TCP-MIB.mib")
Mib_Load("UDP-MIB.mib")

; Create an SNMPv3 authPriv session if the agent requires user-based security.
; Define sess = SNMP_CreateV3Session("192.0.0.1", 161, "user", #SNMP_SEC_LEVEL_AUTHPRIV, #SNMP_AUTH_SHA256, "authpass", #SNMP_PRIV_AES256, "privpass")

; Create an SNMPv2c session using the default port 161 and community "public".
Define sess = SNMP_CreateV2Session("192.0.0.1", 161, "public")

; Create a reusable GET builder attached to the session.
Define get = SNMP_Get_Create(sess)


Debug "==================== FIRST GET ================="

; Configure the builder to send a standard GET request.
SNMP_Get_SetPdu(get, #PDU_GET)

; Add the OIDs to query in the same SNMP request.
SNMP_Get_Add(get, "1.3.6.1.2.1.1.1.0") ; sysDescr.0
SNMP_Get_Add(get, "1.3.6.1.2.1.1.6.0")	; sysLocation.0
SNMP_Get_Add(get, "1.3.6.1.2.1.1.5.0")	; sysName.0

; Execute the request synchronously; results are stored in the GET builder.
If SNMP_Get_Execute(get)
	
	; Read values from the builder by OID after a successful execution.
	Debug "sysDescr  = " + SNMP_Get_Value(get, "1.3.6.1.2.1.1.1.0")
	Debug "sysLocation = " + SNMP_Get_Value(get, "1.3.6.1.2.1.1.6.0")
	Debug "sysName = " 	  + SNMP_Get_Value(get, "1.3.6.1.2.1.1.5.0")
	
Else
	
	; Security errors include SNMPv3 REPORT, authentication, privacy, timeout, or transport failures.
	If SNMP_Get_GetLastSecurityError(get) <> ""
		Debug "GET security failed: " + SNMP_Get_GetLastSecurityError(get)
		
		; SNMP errors include noSuchName, noAccess, wrongType, tooBig, and similar PDU errors.
	Else
		Debug "GET failed on OID " + SNMP_Get_GetLastErrorOID(get) + ": " + SNMP_Get_GetLastErrorString(get)
	EndIf
	
EndIf

; Clear the builder so it can be reused for another request.
SNMP_Get_Clear(get)


Debug "==================== SECOND GET ================="

; Query a single OID and display both MIB-aware and raw ASN.1 type information.
Define oid.s = "1.3.6.1.2.1.1.6.0"

; Add the OID to the reused GET builder.
SNMP_Get_Add(get, oid)

; Execute the second GET request.
If SNMP_Get_Execute(get)
	
	; Display the value with the type resolved through loaded MIB metadata when available.
	Debug oid + " = " + SNMP_Get_ValueMibTypeString(get, oid) + ": " + SNMP_Get_Value(get, oid)
	
	; Display the value with the raw decoded ASN.1/SNMP type.
	Debug oid + " = " + SNMP_Get_ValueTypeString(get, oid) + ": " + SNMP_Get_Value(get, oid)
	
Else
	Debug "GET failed"
EndIf

; Free the GET builder when it is no longer needed.
SNMP_Get_Free(get)

; Destroy the session and release network/transaction resources.
SNMP_DestroySession(sess)
; IDE Options = PureBasic 6.30 (Windows - x64)
; CursorPosition = 16
; Folding = -
; EnableXP
; DPIAware
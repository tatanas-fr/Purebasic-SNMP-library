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


; Callback called once for each decoded result stored in the GET builder.
; userData is used here to pass the GET builder handle back to the callback.
Procedure.s MyGetPrinter(oid.s, value.s, getHandle.i)
    
    ; Resolve the displayed type using loaded MIB metadata when available.
    Protected type$ = SNMP_Get_ValueMibTypeString(getHandle, oid)

    ; Print the OID, resolved type, and decoded value.
    Debug oid + " = " + type$ + ": " + value

    ; Return the value unchanged; the current API does not require transforming it.
    ProcedureReturn value
EndProcedure

; Create an SNMPv3 authPriv session using SHA-256 authentication and AES-256 privacy.
Define sess = SNMP_CreateV3Session("192.0.0.1", 161, "user", #SNMP_SEC_LEVEL_AUTHPRIV, #SNMP_AUTH_SHA256, "authpass", #SNMP_PRIV_AES256, "privpass")
; Define sess = SNMP_CreateV2Session("192.0.0.1", 161, "public")

; Create a reusable GET builder attached to the SNMP session.
Define get = SNMP_Get_Create(sess)

; Configure the builder to send a GETBULK request with max-repetitions = 10.
; GETBULK can return several rows/values for each requested base OID.
SNMP_Get_SetPdu(get, #PDU_GETBULK, 10)

; Add base OIDs to query with GETBULK.
; ifDescr returns interface descriptions from IF-MIB.
SNMP_Get_Add(get, "1.3.6.1.2.1.2.2.1.2")

; sysLocation is a scalar object; without .0 this behaves like a GETBULK starting point.
SNMP_Get_Add(get, "1.3.6.1.2.1.1.6")

; Execute the GETBULK request synchronously.
If SNMP_Get_Execute(get)    

    ; Iterate over every decoded result and print it through the callback.
    ; The GET builder handle is passed as userData so the callback can resolve MIB-aware types.
    SNMP_Get_IterateResults(get, @MyGetPrinter(), get)

Else

    ; Security errors include SNMPv3 REPORT, authentication, privacy, timeout, or transport failures.
    If SNMP_Get_GetLastSecurityError(get) <> ""
        Debug "GET security failed: " + SNMP_Get_GetLastSecurityError(get)

    ; SNMP errors include tooBig, noSuchObject, noAccess, wrongType, and similar PDU errors.
    Else
        Debug "GET failed on OID " + SNMP_Get_GetLastErrorOID(get) + " : " + SNMP_Get_GetLastErrorString(get)
    EndIf

EndIf


; Free the GET builder and its stored results.
SNMP_Get_Free(get)

; Destroy the session and release network/transaction resources.
SNMP_DestroySession(sess)
; IDE Options = PureBasic 6.30 (Windows - x64)
; CursorPosition = 33
; Folding = -
; EnableXP
; DPIAware
EnableExplicit

; Load the SNMP library and expose its public API in the current namespace.
IncludeFile "SNMP_Lib.pbi"
UseModule SNMP

; Initialize the MIB engine.
; This is required when using SNMP_Set_AddAuto(), because the library must resolve
; the OID and infer the ASN.1 type from MIB metadata.
Mib_Init()


; Create an SNMPv3 authPriv session using SHA-256 authentication and AES-256 privacy.
Define sess = SNMP_CreateV3Session("192.0.0.1", 161, "user", #SNMP_SEC_LEVEL_AUTHPRIV, #SNMP_AUTH_SHA256, "authpass", #SNMP_PRIV_AES256, "privpass")
; Define sess = SNMP_CreateV2Session("192.0.0.1", 161, "public")

; Create a reusable SET builder attached to the session.
Define set = SNMP_Set_Create(sess)


; ============================================================
; 1) SET using a numeric OID
; ============================================================

; Add a SET operation and let the library infer the SNMP value type automatically.
; This OID is sysLocation.0, using the numeric scalar instance form.
SNMP_Set_AddAuto(set, "1.3.6.1.2.1.1.6.0", "myoffice description")

; Execute the SET request synchronously.
If Not SNMP_Set_Execute(set)

    ; Security errors include SNMPv3 REPORT, authentication failure,
    ; privacy/decryption failure, timeout, or transport errors.
    If SNMP_Set_GetLastSecurityError(set) <> ""
        Debug "Security error: " + SNMP_Set_GetLastSecurityError(set)

    ; SNMP errors are errors returned by the agent in the response PDU,
    ; such as notWritable, noAccess, wrongType, wrongValue, etc.
    Else
        Debug "SNMP error: " + SNMP_Set_GetLastErrorString(set)

        ; When available, this is the OID associated with the SNMP error-index.
        Debug "OID: " + SNMP_Set_GetLastErrorOID(set)
    EndIf

Else
    Debug "SET sysLocation.0 completed successfully"
EndIf


; Clear queued SET items and previous error state before reusing the same builder.
SNMP_Set_Clear(set)


; ============================================================
; 2) SET using a symbolic OID
; ============================================================

; Add a symbolic scalar OID.
; With the symbolic-name resolution fix, "sysDescr.0" can be resolved to:
; 1.3.6.1.2.1.1.1.0
;
; Important:
; sysDescr.0 is normally read-only on most SNMP agents.
; This request is therefore expected to fail with a notWritable/readOnly-style error.
SNMP_Set_AddAuto(set, "sysDescr.0", "Lazy Description")

; Execute the second SET request.
If Not SNMP_Set_Execute(set)

    ; Security errors mean the request could not be authenticated, encrypted,
    ; sent, received, or accepted at the SNMPv3/transport level.
    If SNMP_Set_GetLastSecurityError(set) <> ""
        Debug "Security error: " + SNMP_Set_GetLastSecurityError(set)

    ; SNMP errors mean the agent processed the request but rejected the SET operation.
    Else
        Debug "SNMP error: " + SNMP_Set_GetLastErrorString(set)
        Debug "OID: " + SNMP_Set_GetLastErrorOID(set)
    EndIf

Else
    Debug "SET sysDescr.0 completed successfully"
EndIf


; Free the SET builder and its queued items/error state.
SNMP_Set_Free(set)

; Destroy the session and release network/transaction resources.
SNMP_DestroySession(sess)
; IDE Options = PureBasic 6.30 (Windows - x64)
; CursorPosition = 10
; Folding = -
; EnableXP
; DPIAware
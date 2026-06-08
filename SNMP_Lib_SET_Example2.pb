EnableExplicit

; Load the SNMP library and expose its public API in the current namespace.
IncludeFile "SNMP_Lib.pbi"
UseModule SNMP


; Initialize the MIB engine.
; SNMP_Set_AddAuto() needs MIB metadata to infer the ASN.1 type from the OID.
Mib_Init()


; Create an SNMPv3 authPriv session using SHA-256 authentication and AES-256 privacy.
Define sess = SNMP_CreateV3Session("192.0.0.1", 161, "user", #SNMP_SEC_LEVEL_AUTHPRIV, #SNMP_AUTH_SHA256, "authpass", #SNMP_PRIV_AES256, "privpass")
; Define sess = SNMP_CreateV2Session("192.0.0.1", 161, "public")

; Create a SET builder attached to the session.
Define set = SNMP_Set_Create(sess)


; Add a SET value and let the library infer the ASN.1 type from the MIB.
; This numeric OID includes the scalar instance suffix ".0".
SNMP_Set_AddAuto(set, "1.3.6.1.2.1.1.6.0", "myoffice1")

; Alternative examples:
; Numeric scalar OID without ".0"; the helper may resolve it to the scalar instance.
; SNMP_Set_AddAuto(set, "1.3.6.1.2.1.1.6", "myoffice2")

; Symbolic scalar name using the loaded MIB metadata.
; SNMP_Set_AddAuto(set, "sysLocation.0", "myoffice3")

; Add another SET value using a symbolic MIB name.
; sysDescr.0 is usually read-only on many agents, so this may return a notWritable/readOnly error.
SNMP_Set_AddAuto(set, "sysContact.0", "lazy description")


; Execute the SET request synchronously.
If SNMP_Set_Execute(set)
	Debug "Set requests finished"
Else

	; A SET request containing several VarBinds returns only one SNMP error-status/error-index.
	; If you need one error result per OID, create one SET builder per OID And execute them through SNMP_MultiReq.
	; Keep grouped SET requests only when you need all-Or-nothing semantics.
    
    ; Security errors include SNMPv3 REPORT, authentication, privacy, timeout, or transport failures.
    If SNMP_Set_GetLastSecurityError(set) <> ""
        Debug "Security error: " + SNMP_Set_GetLastSecurityError(set)

    ; SNMP errors include notWritable, readOnly, noAccess, wrongType, wrongValue, and similar PDU errors.
    Else
        Debug "SNMP error: " + SNMP_Set_GetLastErrorString(set)

        ; When available, this is the OID associated with the SNMP error-index.
        Debug "OID: " + SNMP_Set_GetLastErrorOID(set)
    EndIf
    
EndIf


; Free the SET builder and its queued items/error state.
SNMP_Set_Free(set)

; Destroy the session and release network/transaction resources.
SNMP_DestroySession(sess)
; IDE Options = PureBasic 6.30 (Windows - x64)
; CursorPosition = 20
; Folding = -
; EnableXP
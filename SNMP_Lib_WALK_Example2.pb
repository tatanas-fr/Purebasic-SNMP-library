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


; Callback called for each WALK result while the WALK is running.
; userData receives the WALK builder handle so the callback can query stored results.
Procedure.s MyWalkPrinter(oid.s, value.s, userData.i)

    ; Check that this OID is already stored in the WALK builder result map.
    If SNMP_Walk_HasValue(userData, oid)

        ; Display the OID, MIB-aware type, and decoded value.
        Debug oid + " = " + SNMP_Walk_GetValueMibTypeString(userData, oid) + ": " + SNMP_Walk_GetValue(userData, oid)
    EndIf

    ; Return the value unchanged; the callback is used here only for display.
    ProcedureReturn value
EndProcedure

; Create an SNMPv3 authPriv session using SHA-256 authentication and AES-256 privacy.
Define sess = SNMP_CreateV3Session("192.0.0.1", 161, "user", #SNMP_SEC_LEVEL_AUTHPRIV, #SNMP_AUTH_SHA256, "authpass", #SNMP_PRIV_AES256, "privpass")
; Define sess = SNMP_CreateV2Session("192.0.0.1", 161, "public")


; ============================================================
; WALK with streaming callback printer function
; ============================================================

; Create a WALK builder attached to the SNMP session.
Define walk = SNMP_Walk_Create(sess)

; Configure the builder to use WALK mode.
; WALK expands internally to repeated GETNEXT requests until the OID leaves the base subtree.
; The maxRepetitions argument is ignored for #PDU_WALK but accepted by the API.
SNMP_Walk_SetPdu(walk, #PDU_WALK, 10)

; Set the root OID of the subtree to walk.
; Here, ifTable/ifEntry columns are walked from IF-MIB.
SNMP_Walk_SetBaseOID(walk, "1.3.6.1.2.1.2.2.1")

Debug "=================== WALK In Progress ==================="

; Execute the WALK synchronously and call MyWalkPrinter for each decoded result.
; Results are still stored in the WALK builder, so they can be queried after execution.
If SNMP_Walk_ExecuteCallback(walk, @MyWalkPrinter(), walk)

    ; Display the number of OIDs collected during the WALK.
    Debug "Walk completed. Total OIDs: " + Str(SNMP_Walk_GetResultCount(walk))
    
Else

    ; Security errors include SNMPv3 REPORT, authentication, privacy, timeout, or transport failures.
    If SNMP_Walk_GetLastSecurityError(walk) <> ""
        Debug "Walk security failed: " + SNMP_Walk_GetLastSecurityError(walk)

    ; SNMP errors include noAccess, tooBig, noSuchObject, and similar PDU errors.
    Else
        Debug "Walk failed on OID " + SNMP_Walk_GetLastErrorOID(walk) + " : " + SNMP_Walk_GetLastErrorString(walk)
    EndIf
EndIf

; Free the WALK builder and its stored results.
SNMP_Walk_Free(walk)

; Destroy the session and release network/transaction resources.
SNMP_DestroySession(sess)
; IDE Options = PureBasic 6.30 (Windows - x64)
; CursorPosition = 33
; Folding = -
; EnableXP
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

; Callback used to print each WALK result after it has been stored in the WALK builder.
; userData receives the WALK builder handle so the callback can resolve MIB-aware types.
Procedure.s MyWalkPrinter(oid.s, value.s, userData.i)

    ; Check that the OID is present in the WALK result map before reading it.
    If SNMP_Walk_HasValue(userData, oid)

        ; Display the OID, MIB-aware type, and decoded value.
        Debug oid + " = " + SNMP_Walk_GetValueMibTypeString(userData, oid) + ": " + SNMP_Walk_GetValue(userData, oid)
    EndIf

    ; Return the value unchanged; the callback is used here only for display.
    ProcedureReturn value
EndProcedure

; Create an SNMPv3 authPriv session using SHA-256 authentication and AES-256 privacy.
; Define sess = SNMP_CreateV3Session("192.0.0.1", 161, "user", #SNMP_SEC_LEVEL_AUTHPRIV, #SNMP_AUTH_SHA256, "authpass", #SNMP_PRIV_AES256, "privpass")
Define sess = SNMP_CreateV2Session("192.0.0.1", 161, "public")

; ============================================================
; 1) WALK example
; ============================================================

; Create a WALK builder attached to the session.
Define walk = SNMP_Walk_Create(sess)

; Configure the builder to use WALK mode.
; WALK expands internally to repeated GETNEXT requests until the OID leaves the base subtree.
SNMP_Walk_SetPdu(walk, #PDU_WALK)

; Set the root OID of the subtree to walk.
; Here, ifTable/ifEntry columns are walked from IF-MIB.
SNMP_Walk_SetBaseOID(walk, "1.3.6.1.2.1.2.2.1")


Debug "=================== WALK In Progress ==================="

; Execute the WALK synchronously; decoded values are stored in the WALK builder.
If SNMP_Walk_Execute(walk)

    ; Display the number of OIDs collected during the WALK.
    Debug "Walk completed. Total OIDs: " + Str(SNMP_Walk_GetResultCount(walk))

    ; Iterate over all collected values and print them through the callback.
    SNMP_Walk_IterateResults(walk, @MyWalkPrinter(), walk)

Else

    ; Security errors include SNMPv3 REPORT, authentication, privacy, timeout, or transport failures.
    If SNMP_Walk_GetLastSecurityError(walk) <> ""
        Debug "Walk security failed: " + SNMP_Walk_GetLastSecurityError(walk)

    ; SNMP errors include noAccess, tooBig, noSuchObject, and similar PDU errors.
    Else
        Debug "Walk failed on OID " + SNMP_Walk_GetLastErrorOID(walk) + " : " + SNMP_Walk_GetLastErrorString(walk)
    EndIf
EndIf


; Clear results and errors so the WALK builder can be reused.
SNMP_Walk_Clear(walk)


; ============================================================
; 2) BULKWALK example with a custom userData list
; ============================================================

; Structure used to store one value copied from the BULKWALK callback.
Structure BulkWalkEntry
    oid.s
    value.s
EndStructure

; Structure passed as callback userData.
; It owns a list that will receive all callback results.
Structure BulkWalkUserData
    List values.BulkWalkEntry()
EndStructure

; Callback used to copy each BULKWALK result into a user-defined list.
; userData is expected to point to a BulkWalkUserData structure.
Procedure.s MyBulkWalkPrinter(oid.s, value.s, userData.i) 

    ; Cast the generic userData integer back to the expected structure pointer.
    Protected *data.BulkWalkUserData = userData

    ; Store the OID and value in the user-provided list when userData is valid.
    If *data
        AddElement(*data\values())
        *data\values()\oid = oid
        *data\values()\value = value
    EndIf

    ; Return the value unchanged; the callback is used here only for collection.
    ProcedureReturn value
EndProcedure


; Configure the builder to use BULKWALK mode.
; BULKWALK expands internally to repeated GETBULK requests.
; maxRepetitions controls how many values each GETBULK response may return.
SNMP_Walk_SetPdu(walk, #PDU_BULKWALK, 10)

; Reuse the same IF-MIB subtree as the previous WALK example.
SNMP_Walk_SetBaseOID(walk, "1.3.6.1.2.1.2.2.1")

; Create the userData structure that will receive callback results.
Define myList.BulkWalkUserData

Debug "=================== BULKWALK In Progress ==================="

; Execute the BULKWALK synchronously; decoded values are stored in the WALK builder.
If SNMP_Walk_Execute(walk)

    ; Display the number of OIDs collected during the BULKWALK.
    Debug "BulkWalk completed. Total OIDs: " + Str(SNMP_Walk_GetResultCount(walk))

    ; Copy all collected values into myList through the callback.
    SNMP_Walk_IterateResults(walk, @MyBulkWalkPrinter(), @myList)
    
    ; Iterate over the user-defined list populated by the callback.
    ForEach myList\values()

        ; Display the value by reading it back from the WALK builder with MIB-aware type information.
        Debug myList\values()\oid + " = " + SNMP_Walk_GetValueMibTypeString(walk, myList\values()\oid) + ": " + SNMP_Walk_GetValue(walk, myList\values()\oid)

        ; Or display the value copied directly into the custom list by the callback.
        Debug myList\values()\oid + " = " + myList\values()\value
    Next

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
; CursorPosition = 140
; FirstLine = 112
; Folding = --
; EnableXP
; DPIAware
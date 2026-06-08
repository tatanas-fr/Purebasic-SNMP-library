EnableExplicit

; Load the SNMP library and expose its public API in the current namespace.
IncludeFile "SNMP_Lib.pbi"
UseModule SNMP

; Create two SNMPv3 authPriv sessions.
; In this example both sessions target the same agent, but they could target different devices.
Define sess1 = SNMP_CreateV3Session("192.0.0.1", 161, "user", #SNMP_SEC_LEVEL_AUTHPRIV, #SNMP_AUTH_SHA256, "authpass", #SNMP_PRIV_AES256, "privpass")
; Define sess1 = SNMP_CreateV2Session("192.0.0.1", 161, "public")
Define sess2 = SNMP_CreateV3Session("192.0.0.1", 161, "user", #SNMP_SEC_LEVEL_AUTHPRIV, #SNMP_AUTH_SHA256, "authpass", #SNMP_PRIV_AES256, "privpass")
; Define sess2 = SNMP_CreateV2Session("192.0.0.1", 161, "public")


; Create a MultiReq container used to execute several requests together.
Define mr = SNMP_MultiReq_Create()


; ============================================================
; First SET request
; ============================================================

; Create a SET builder attached to the first session.
Define set1 = SNMP_Set_Create(sess1)

; Add one SET operation.
; sysContact.0 is explicitly encoded as an SNMP string value.
SNMP_Set_Add(set1, "1.3.6.1.2.1.1.4.0", #SNMP_TYPE_STRING, "mymail20")

; Add this SET builder as one work item in the MultiReq container.
SNMP_MultiReq_AddSet(mr, set1)


; ============================================================
; Second SET request
; ============================================================

; Create another SET builder attached to the second session.
Define set2 = SNMP_Set_Create(sess2)

; Add one SET operation.
; sysLocation.0 is explicitly encoded as an SNMP string value.
SNMP_Set_Add(set2, "1.3.6.1.2.1.1.6.0", #SNMP_TYPE_STRING, "myoffice20")

; Add this second SET builder to the same MultiReq container.
SNMP_MultiReq_AddSet(mr, set2)


; Prepare the array that will receive one SNMP_CollectResult per queued SET request.
Dim results.SNMP_CollectResult(0)

; Execute all queued SET requests.
; MultiReq starts each SET transaction, polls the involved sessions, then fills results().
SNMP_MultiReq_Execute(mr, results())


; Display the result of each request.
Define i
For i = 0 To ArraySize(results())

    ; Display the session handle associated with this result.
    Debug "Session " + Str(results(i)\session)

    ; If the SET request failed, display the collected error.
    If results(i)\success = #False
        Debug "  ERROR: " + results(i)\lastErrorString

        ; When available, display the OID associated with the SNMP error-index.
        If results(i)\lastErrorOID <> ""
            Debug "  Error OID: " + results(i)\lastErrorOID
        EndIf

        Continue
    EndIf

    ; Iterate over values returned or confirmed for this SET result.
    ForEach results(i)\values()
        Debug "  " + MapKey(results(i)\values()) + " = " + results(i)\values()\value
    Next

Next


; Free the MultiReq container.
; This does not free SET builders or sessions owned by the caller.
SNMP_MultiReq_Free(mr)

; Free the SET builders and their stored items/errors.
SNMP_Set_Free(set1)
SNMP_Set_Free(set2)

; Destroy sessions and release network/transaction resources.
SNMP_DestroySession(sess1)
SNMP_DestroySession(sess2)
; IDE Options = PureBasic 6.30 (Windows - x64)
; CursorPosition = 10
; Folding = -
; EnableXP
; DPIAware
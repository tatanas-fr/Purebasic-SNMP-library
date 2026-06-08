EnableExplicit

; Load the SNMP library.
IncludeFile "SNMP_Lib.pbi"

; Expose the public SNMP module API in the current namespace.
UseModule SNMP

; Optionnal : Initialize the MIB engine before loading additional MIB files.
Mib_Init()

; Optionnal : Load common MIB files used to resolve OID names, types, and textual conventions.
Mib_Load("IF-MIB.mib")
Mib_Load("IP-MIB.mib")
Mib_Load("TCP-MIB.mib")
Mib_Load("UDP-MIB.mib")

; Create two SNMPv3 authPriv sessions.
; In this example both sessions target the same agent, but they could target different devices.
Define sess1 = SNMP_CreateV3Session("192.0.0.1", 161, "user", #SNMP_SEC_LEVEL_AUTHPRIV, #SNMP_AUTH_SHA256, "authpass", #SNMP_PRIV_AES256, "privpass")
; Define sess1 = SNMP_CreateV2Session("192.0.0.1", 161, "public")
Define sess2 = SNMP_CreateV3Session("192.0.0.1", 161, "user", #SNMP_SEC_LEVEL_AUTHPRIV, #SNMP_AUTH_SHA256, "authpass", #SNMP_PRIV_AES256, "privpass")
; Define sess2 = SNMP_CreateV2Session("192.0.0.1", 161, "public")

; Create a MultiReq container used to group several SNMP operations.
Define req = SNMP_MultiReq_Create()

; Add an iterative WALK on the system subtree using repeated GETNEXT requests.
SNMP_MultiReq_AddRequest(req, sess1, #PDU_WALK, "1.3.6.1.2.1.1")

; Add a single GET request on sysContact.0 using the first session.
SNMP_MultiReq_AddRequest(req, sess1, #PDU_GET, "1.3.6.1.2.1.1.4.0")

; Add a single GET request on sysLocation.0 using the second session.
SNMP_MultiReq_AddRequest(req, sess2, #PDU_GET, "1.3.6.1.2.1.1.6.0")

; Add an iterative BULKWALK on the interfaces subtree using repeated GETBULK requests.
; maxRepetitions controls how many values each GETBULK response may return.
SNMP_MultiReq_AddRequest(req, sess2, #PDU_BULKWALK, "1.3.6.1.2.1.2", 25)

; Prepare the array that will receive one SNMP_CollectResult per added request.
Dim results.SNMP_CollectResult(0)

; Execute all queued requests and fill the results array.
; MultiReq starts the requests, polls the involved sessions, then copies each final result.
SNMP_MultiReq_Execute(req, results())

; Variables used while displaying collected values.
Define i, oid.s, type.s

; Iterate over each request result.
For i = 0 To ArraySize(results())

    ; Display metadata about the original request.
    Debug "Request #" + Str(results(i)\requestIndex)
    Debug "Session " + Str(results(i)\session)
    Debug "Request OID: " + results(i)\requestOID
    
    ; Check whether this request completed successfully.
    If results(i)\success = #False

        ; Display the readable error collected for this request.
        Debug "  ERROR: " + results(i)\lastErrorString
        
        ; When available, display the OID associated with the SNMP error-index.
        If results(i)\lastErrorOID <> ""
            Debug "  Error OID: " + results(i)\lastErrorOID
        EndIf
        
        ; Skip value display for failed requests.
        Continue
    EndIf
    
    ; Iterate over all values collected for this request.
    ForEach results(i)\values()

        ; The result map key is the decoded OID.
        oid = MapKey(results(i)\values())

        ; Resolve the value type using MIB metadata when available.
        type = SNMP_ValueMibTypeString(oid, results(i)\values()\asnType)
        
        ; Display OID, resolved type, and decoded value.
        Debug "  " + oid + " [" + type + "] = " + results(i)\values()\value
    Next
Next

; Free the MultiReq container.
; This does not destroy sessions; sessions are still owned by the caller.
SNMP_MultiReq_Free(req)

; Destroy sessions and release their network/transaction resources.
SNMP_DestroySession(sess1)
SNMP_DestroySession(sess2)
; IDE Options = PureBasic 6.30 (Windows - x64)
; CursorPosition = 22
; Folding = -
; EnableXP
; DPIAware
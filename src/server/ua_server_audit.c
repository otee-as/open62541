/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 *    Copyright 2026 (c) OTee AS
 */

/* The audit Events of OPC 10000-4 6.5. Every field follows OPC 10000-5 6.4.
 * Events are raised from the Server object unless 6.4 names another source. */

#include "ua_server_internal.h"
#include "mp_printf.h"

#ifdef UA_ENABLE_AUDITING

/* An audit Event reports an action; OPC 10000-5 leaves the Severity to us */
#define AUDIT_SEVERITY 100
#define AUDIT_SEVERITY_FAILED 500

static const UA_NodeId serverObject = {0, UA_NODEIDTYPE_NUMERIC, {UA_NS0ID_SERVER}};

static UA_StatusCode
setField(UA_KeyValueMap *map, const char *path, const void *value,
         const UA_DataType *type) {
    return UA_KeyValueMap_setScalar(map, UA_QUALIFIEDNAME(0, (char*)(uintptr_t)path),
                                    value, type);
}

static UA_StatusCode
setArrayField(UA_KeyValueMap *map, const char *path, const void *array,
              size_t size, const UA_DataType *type) {
    UA_Variant v;
    UA_Variant_setArray(&v, (void*)(uintptr_t)array, size, type);
    return UA_KeyValueMap_set(map, UA_QUALIFIEDNAME(0, (char*)(uintptr_t)path), &v);
}

/* The SecureChannelId as String (OPC 10000-5 6.4.5) */
static UA_String
channelIdString(const UA_SecureChannel *channel, char *buf, size_t len) {
    UA_UInt32 id = channel ? channel->securityToken.channelId : 0;
    mp_snprintf(buf, len, "%" PRIu32, id);
    return UA_STRING(buf);
}

/* Upper-case hex of the SHA1 thumbprint the channel computed, or empty */
static UA_String
thumbprintString(const UA_SecureChannel *channel, char *buf, size_t len) {
    if(!channel || channel->remoteCertificate.length == 0 || len < 41)
        return UA_STRING_NULL;
    static const char hex[] = "0123456789ABCDEF";
    for(size_t i = 0; i < 20; i++) {
        buf[2*i] = hex[channel->remoteCertificateThumbprint[i] >> 4];
        buf[2*i+1] = hex[channel->remoteCertificateThumbprint[i] & 0x0f];
    }
    buf[40] = 0;
    return UA_STRING(buf);
}

/* Fill the AuditEventType fields (6.4.3) and raise the Event. The map is
 * consumed. A failure carries its StatusCode in the Message, and in
 * StatusCodeId for the types that have it. */
static void
auditEmit(UA_Server *server, UA_UInt32 eventType, const UA_NodeId *source,
          const char *sourceName, const UA_String *clientUserId,
          UA_StatusCode res, UA_Boolean statusCodeId, UA_KeyValueMap *map) {
    UA_EventLoop *el = server->config.eventLoop;
    UA_DateTime now = el->dateTime_now(el);
    UA_Boolean status = !UA_StatusCode_isBad(res);
    UA_String sn = UA_STRING((char*)(uintptr_t)sourceName);
    UA_String entry = (server->auditRequest) ?
        server->auditRequest->auditEntryId : UA_STRING_NULL;
    UA_String user = (clientUserId) ? *clientUserId : UA_STRING_NULL;
    UA_LocalizedText msg = UA_LOCALIZEDTEXT("", (char*)(uintptr_t)
                                            (status ? sourceName : UA_StatusCode_name(res)));

    UA_StatusCode r = setField(map, "/ActionTimeStamp", &now, &UA_TYPES[UA_TYPES_DATETIME]);
    r |= setField(map, "/Status", &status, &UA_TYPES[UA_TYPES_BOOLEAN]);
    r |= setField(map, "/ServerId", &server->config.applicationDescription.applicationUri,
                  &UA_TYPES[UA_TYPES_STRING]);
    r |= setField(map, "/ClientAuditEntryId", &entry, &UA_TYPES[UA_TYPES_STRING]);
    r |= setField(map, "/ClientUserId", &user, &UA_TYPES[UA_TYPES_STRING]);
    r |= setField(map, "/SourceName", &sn, &UA_TYPES[UA_TYPES_STRING]);
    r |= setField(map, "/Message", &msg, &UA_TYPES[UA_TYPES_LOCALIZEDTEXT]);
    if(statusCodeId)
        r |= setField(map, "/StatusCodeId", &res, &UA_TYPES[UA_TYPES_STATUSCODE]);

    if(r == UA_STATUSCODE_GOOD) {
        UA_EventDescription ed;
        memset(&ed, 0, sizeof(ed));
        ed.sourceNode = (source) ? *source : serverObject;
        ed.eventType = UA_NODEID_NUMERIC(0, eventType);
        ed.severity = status ? AUDIT_SEVERITY : AUDIT_SEVERITY_FAILED;
        ed.eventFields = map;
        r = createEvent(server, &ed, NULL);
    }
    if(r != UA_STATUSCODE_GOOD)
        UA_LOG_WARNING(server->config.logging, UA_LOGCATEGORY_SERVER,
                       "Audit Event %s not raised: %s", sourceName,
                       UA_StatusCode_name(r));
    UA_KeyValueMap_clear(map);
}

void
auditOpenSecureChannel(UA_Server *server, UA_SecureChannel *channel,
                       const UA_String *policyUri, UA_MessageSecurityMode mode,
                       UA_SecurityTokenRequestType type, UA_UInt32 lifetime,
                       const UA_ByteString *clientCertificate, UA_StatusCode res) {
    /* 6.5.5: every ISSUE, and a RENEW only when it fails */
    if(type == UA_SECURITYTOKENREQUESTTYPE_RENEW && !UA_StatusCode_isBad(res))
        return;
    char idBuf[16], tpBuf[48];
    UA_String id = channelIdString(channel, idBuf, sizeof(idBuf));
    UA_String tp = thumbprintString(channel, tpBuf, sizeof(tpBuf));
    UA_String user = UA_STRING("System/OpenSecureChannel"); /* 6.4.6 */
    UA_Duration lt = (UA_Duration)lifetime;
    UA_ByteString cert = clientCertificate ? *clientCertificate : UA_BYTESTRING_NULL;
    UA_String uri = policyUri ? *policyUri : UA_STRING_NULL;
    UA_KeyValueMap map = UA_KEYVALUEMAP_NULL;
    setField(&map, "/SecureChannelId", &id, &UA_TYPES[UA_TYPES_STRING]);
    setField(&map, "/ClientCertificate", &cert, &UA_TYPES[UA_TYPES_BYTESTRING]);
    setField(&map, "/ClientCertificateThumbprint", &tp, &UA_TYPES[UA_TYPES_STRING]);
    setField(&map, "/RequestType", &type, &UA_TYPES[UA_TYPES_SECURITYTOKENREQUESTTYPE]);
    setField(&map, "/SecurityPolicyUri", &uri, &UA_TYPES[UA_TYPES_STRING]);
    setField(&map, "/SecurityMode", &mode, &UA_TYPES[UA_TYPES_MESSAGESECURITYMODE]);
    setField(&map, "/RequestedLifetime", &lt, &UA_TYPES[UA_TYPES_DURATION]);
    auditEmit(server, UA_NS0ID_AUDITOPENSECURECHANNELEVENTTYPE, NULL,
              "SecureChannel/OpenSecureChannel", &user, res, true, &map);
}

void
auditCloseSecureChannel(UA_Server *server, UA_SecureChannel *channel) {
    char idBuf[16];
    UA_String id = channelIdString(channel, idBuf, sizeof(idBuf));
    UA_String user = UA_STRING("System/CloseSecureChannel");
    UA_KeyValueMap map = UA_KEYVALUEMAP_NULL;
    setField(&map, "/SecureChannelId", &id, &UA_TYPES[UA_TYPES_STRING]);
    auditEmit(server, UA_NS0ID_AUDITCHANNELEVENTTYPE, NULL,
              "SecureChannel/CloseSecureChannel", &user, UA_STATUSCODE_GOOD, true, &map);
}

/* OPC 10000-5 6.4.13 to 6.4.18: the subtype names the kind of failure */
static UA_UInt32
certificateEventType(UA_StatusCode res) {
    switch(res) {
    case UA_STATUSCODE_BADCERTIFICATETIMEINVALID:
    case UA_STATUSCODE_BADCERTIFICATEISSUERTIMEINVALID:
        return UA_NS0ID_AUDITCERTIFICATEEXPIREDEVENTTYPE;
    case UA_STATUSCODE_BADCERTIFICATEUNTRUSTED:
    case UA_STATUSCODE_BADCERTIFICATECHAININCOMPLETE:
        return UA_NS0ID_AUDITCERTIFICATEUNTRUSTEDEVENTTYPE;
    case UA_STATUSCODE_BADCERTIFICATEREVOKED:
    case UA_STATUSCODE_BADCERTIFICATEISSUERREVOKED:
    case UA_STATUSCODE_BADCERTIFICATEREVOCATIONUNKNOWN:
    case UA_STATUSCODE_BADCERTIFICATEISSUERREVOCATIONUNKNOWN:
        return UA_NS0ID_AUDITCERTIFICATEREVOKEDEVENTTYPE;
    case UA_STATUSCODE_BADCERTIFICATEHOSTNAMEINVALID:
    case UA_STATUSCODE_BADCERTIFICATEURIINVALID:
        return UA_NS0ID_AUDITCERTIFICATEDATAMISMATCHEVENTTYPE;
    case UA_STATUSCODE_BADCERTIFICATEUSENOTALLOWED:
    case UA_STATUSCODE_BADCERTIFICATEISSUERUSENOTALLOWED:
        return UA_NS0ID_AUDITCERTIFICATEMISMATCHEVENTTYPE;
    default:
        return UA_NS0ID_AUDITCERTIFICATEINVALIDEVENTTYPE;
    }
}

void
auditCertificate(UA_Server *server, const UA_ByteString *certificate,
                 UA_StatusCode res) {
    UA_UInt32 type = certificateEventType(res);
    UA_KeyValueMap map = UA_KEYVALUEMAP_NULL;
    setField(&map, "/Certificate", certificate, &UA_TYPES[UA_TYPES_BYTESTRING]);
    if(type == UA_NS0ID_AUDITCERTIFICATEDATAMISMATCHEVENTTYPE) {
        /* 6.4.13: "Either the InvalidHostname or InvalidUri shall be provided" */
        UA_String empty = UA_STRING_NULL;
        UA_String which = UA_STRING("ApplicationUri");
        setField(&map, "/InvalidHostname",
                 res == UA_STATUSCODE_BADCERTIFICATEHOSTNAMEINVALID ? &which : &empty,
                 &UA_TYPES[UA_TYPES_STRING]);
        setField(&map, "/InvalidUri",
                 res == UA_STATUSCODE_BADCERTIFICATEURIINVALID ? &which : &empty,
                 &UA_TYPES[UA_TYPES_STRING]);
    }
    auditEmit(server, type, NULL, "Security/Certificate", NULL, res, true, &map);
}

/* The UserIdentityToken of 6.4.10, with the password removed */
static UA_StatusCode
tokenWithoutSecret(const UA_ExtensionObject *in, UA_ExtensionObject *out) {
    UA_StatusCode res = UA_ExtensionObject_copy(in, out);
    if(res == UA_STATUSCODE_GOOD &&
       out->encoding >= UA_EXTENSIONOBJECT_DECODED &&
       out->content.decoded.type == &UA_TYPES[UA_TYPES_USERNAMEIDENTITYTOKEN]) {
        UA_UserNameIdentityToken *t =
            (UA_UserNameIdentityToken*)out->content.decoded.data;
        UA_ByteString_clear(&t->password);
        UA_String_clear(&t->encryptionAlgorithm);
    }
    if(res == UA_STATUSCODE_GOOD &&
       out->encoding >= UA_EXTENSIONOBJECT_DECODED &&
       out->content.decoded.type == &UA_TYPES[UA_TYPES_ISSUEDIDENTITYTOKEN]) {
        /* An issued token is a bearer secret, like a password */
        UA_IssuedIdentityToken *t = (UA_IssuedIdentityToken*)out->content.decoded.data;
        UA_ByteString_clear(&t->tokenData);
        UA_String_clear(&t->encryptionAlgorithm);
    }
    return res;
}

void
auditSessionService(UA_Server *server, UA_SecureChannel *channel,
                    const UA_DataType *requestType, const UA_Request *request,
                    const UA_Response *response) {
    char idBuf[16], tpBuf[48];
    UA_String chId = channelIdString(channel, idBuf, sizeof(idBuf));
    UA_StatusCode res = response->responseHeader.serviceResult;
    UA_KeyValueMap map = UA_KEYVALUEMAP_NULL;

    if(requestType == &UA_TYPES[UA_TYPES_CREATESESSIONREQUEST]) {
        const UA_CreateSessionRequest *req = &request->createSessionRequest;
        const UA_CreateSessionResponse *resp = &response->createSessionResponse;
        UA_String tp = thumbprintString(channel, tpBuf, sizeof(tpBuf));
        UA_String user = UA_STRING("System/CreateSession"); /* 6.4.8 */
        UA_NodeId sid = UA_StatusCode_isBad(res) ? UA_NODEID_NULL : resp->sessionId;
        setField(&map, "/SessionId", &sid, &UA_TYPES[UA_TYPES_NODEID]);
        setField(&map, "/SecureChannelId", &chId, &UA_TYPES[UA_TYPES_STRING]);
        setField(&map, "/ClientCertificate", &req->clientCertificate,
                 &UA_TYPES[UA_TYPES_BYTESTRING]);
        setField(&map, "/ClientCertificateThumbprint", &tp, &UA_TYPES[UA_TYPES_STRING]);
        setField(&map, "/RevisedSessionTimeout", &resp->revisedSessionTimeout,
                 &UA_TYPES[UA_TYPES_DURATION]);
        auditEmit(server, UA_NS0ID_AUDITCREATESESSIONEVENTTYPE, NULL,
                  "Session/CreateSession", &user, res, false, &map);
        return;
    }

    if(requestType == &UA_TYPES[UA_TYPES_ACTIVATESESSIONREQUEST]) {
        const UA_ActivateSessionRequest *req = &request->activateSessionRequest;
        UA_Session *session =
            getSessionByToken(server, &req->requestHeader.authenticationToken);
        UA_NodeId sid = (session) ? session->sessionId : UA_NODEID_NULL;
        UA_String user = UA_STRING_NULL;
        if(session && !UA_StatusCode_isBad(res)) {
            user = session->clientUserIdOfSession;
        } else if(req->userIdentityToken.encoding >= UA_EXTENSIONOBJECT_DECODED &&
                  req->userIdentityToken.content.decoded.type ==
                  &UA_TYPES[UA_TYPES_USERNAMEIDENTITYTOKEN]) {
            /* A failed activation is audited under the name it tried */
            user = ((UA_UserNameIdentityToken*)
                    req->userIdentityToken.content.decoded.data)->userName;
        }
        UA_ExtensionObject token;
        UA_ExtensionObject_init(&token);
        tokenWithoutSecret(&req->userIdentityToken, &token);
        setField(&map, "/SessionId", &sid, &UA_TYPES[UA_TYPES_NODEID]);
        setArrayField(&map, "/ClientSoftwareCertificates", req->clientSoftwareCertificates,
                      req->clientSoftwareCertificatesSize,
                      &UA_TYPES[UA_TYPES_SIGNEDSOFTWARECERTIFICATE]);
        setField(&map, "/UserIdentityToken", &token, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);
        setField(&map, "/SecureChannelId", &chId, &UA_TYPES[UA_TYPES_STRING]);
        UA_ExtensionObject_clear(&token);
        auditEmit(server, UA_NS0ID_AUDITACTIVATESESSIONEVENTTYPE, NULL,
                  "Session/ActivateSession", &user, res, false, &map);
    }
    /* CloseSession is audited where the Session is removed */
}

void
auditSessionEnd(UA_Server *server, const UA_Session *session,
                UA_ShutdownReason reason) {
    if(session == &server->adminSession)
        return;
    /* 6.5.6: Timeout, CloseSession for the Service, Terminated otherwise */
    const char *sourceName = "Session/Terminated";
    if(reason == UA_SHUTDOWNREASON_TIMEOUT)
        sourceName = "Session/Timeout";
    else if(reason == UA_SHUTDOWNREASON_CLOSE &&
            server->auditRequestType == &UA_TYPES[UA_TYPES_CLOSESESSIONREQUEST])
        sourceName = "Session/CloseSession";
    UA_KeyValueMap map = UA_KEYVALUEMAP_NULL;
    setField(&map, "/SessionId", &session->sessionId, &UA_TYPES[UA_TYPES_NODEID]);
    auditEmit(server, UA_NS0ID_AUDITSESSIONEVENTTYPE, NULL, sourceName,
              &session->clientUserIdOfSession, UA_STATUSCODE_GOOD, false, &map);
}

void
auditCancel(UA_Server *server, UA_Session *session, UA_UInt32 requestHandle,
            UA_StatusCode res) {
    UA_KeyValueMap map = UA_KEYVALUEMAP_NULL;
    setField(&map, "/SessionId", &session->sessionId, &UA_TYPES[UA_TYPES_NODEID]);
    setField(&map, "/RequestHandle", &requestHandle, &UA_TYPES[UA_TYPES_UINT32]);
    auditEmit(server, UA_NS0ID_AUDITCANCELEVENTTYPE, NULL, "Session/Cancel",
              &session->clientUserIdOfSession, res, false, &map);
}

/* Event delivery checks no Role, so every subscriber on the Server object sees
 * an audit Event. A value a Session could not read itself, and the arguments
 * of a Method that moves key material, never enter one. */
static UA_Boolean
readableByAnyone(UA_Server *server, const UA_NodeId *nodeId) {
    const UA_Node *node = UA_NODESTORE_GET(server, nodeId);
    if(!node)
        return false;
    UA_Boolean ok = false;
    if(node->head.nodeClass == UA_NODECLASS_VARIABLE) {
        /* No Session: the AccessControl answers for one holding no Role */
        UA_Byte user = server->config.accessControl.getUserAccessLevel(
            server, &server->config.accessControl, NULL, NULL, nodeId, node->head.context);
        ok = (node->variableNode.accessLevel & user & UA_ACCESSLEVELMASK_READ) != 0;
    }
    UA_NODESTORE_RELEASE(server, node);
    return ok;
}

static const UA_UInt32 secretMethods[] = {
    UA_NS0ID_PUBLISHSUBSCRIBE_SETSECURITYKEYS,      /* CurrentKey, FutureKeys */
    UA_NS0ID_PUBLISHSUBSCRIBE_GETSECURITYKEYS,      /* the keys, as outputs */
    UA_NS0ID_SERVERCONFIGURATION_UPDATECERTIFICATE, /* PrivateKey */
    UA_NS0ID_SERVERCONFIGURATION_CREATESIGNINGREQUEST,
    UA_NS0ID_SERVERCONFIGURATION_GETREJECTEDLIST
};

/* Role management names who holds which Role, which only a SecurityAdmin
 * reads (Part 18 4.4.1). Every Role has its own instance of these Methods, and
 * a Role added at runtime gets new ones, so they are known by BrowseName. */
static const char *secretRoleMethods[] = {
    "AddIdentity", "RemoveIdentity", "AddApplication", "RemoveApplication",
    "AddEndpoint", "RemoveEndpoint", "AddRole", "RemoveRole"
};

static UA_Boolean
carriesSecrets(UA_Server *server, const UA_NodeId *methodId) {
    if(methodId->namespaceIndex == 0 && methodId->identifierType == UA_NODEIDTYPE_NUMERIC) {
        for(size_t i = 0; i < sizeof(secretMethods) / sizeof(secretMethods[0]); i++) {
            if(methodId->identifier.numeric == secretMethods[i])
                return true;
        }
    }
    const UA_Node *node = UA_NODESTORE_GET(server, methodId);
    if(!node)
        return false;
    UA_Boolean secret = false;
    if(node->head.browseName.namespaceIndex == 0) {
        for(size_t i = 0; i < sizeof(secretRoleMethods) / sizeof(secretRoleMethods[0]); i++) {
            UA_String n = UA_STRING((char*)(uintptr_t)secretRoleMethods[i]);
            secret = secret || UA_String_equal(&node->head.browseName.name, &n);
        }
    }
    UA_NODESTORE_RELEASE(server, node);
    return secret;
}

void
auditWrite(UA_Server *server, UA_Session *session, const UA_WriteValue *wv,
           const UA_DataValue *oldValue, UA_StatusCode res) {
    if(session == &server->adminSession)
        return;
    UA_KeyValueMap map = UA_KEYVALUEMAP_NULL;
    UA_Variant none;
    UA_Variant_init(&none);
    /* Every subscriber sees the Event: a Value is published only if a Session
     * with no Role could read it, whoever wrote it and however the write ended */
    UA_Boolean show = wv->attributeId != UA_ATTRIBUTEID_VALUE ||
        readableByAnyone(server, &wv->nodeId);
    setField(&map, "/AttributeId", &wv->attributeId, &UA_TYPES[UA_TYPES_UINT32]);
    setField(&map, "/IndexRange", &wv->indexRange, &UA_TYPES[UA_TYPES_STRING]);
    UA_KeyValueMap_set(&map, UA_QUALIFIEDNAME(0, "/NewValue"),
                       (show && wv->value.hasValue) ? &wv->value.value : &none);
    UA_KeyValueMap_set(&map, UA_QUALIFIEDNAME(0, "/OldValue"),
                       (show && oldValue && oldValue->hasValue) ? &oldValue->value : &none);
    /* 6.4.24: the SourceNode is the Node that was written */
    auditEmit(server, UA_NS0ID_AUDITWRITEUPDATEEVENTTYPE, &wv->nodeId, "Attribute/Write",
              &session->clientUserIdOfSession, res, false, &map);
}

void
auditCall(UA_Server *server, UA_Session *session,
          const UA_CallMethodRequest *request, const UA_CallMethodResult *result) {
    if(session == &server->adminSession)
        return;
    UA_KeyValueMap map = UA_KEYVALUEMAP_NULL;
    setField(&map, "/MethodId", &request->methodId, &UA_TYPES[UA_TYPES_NODEID]);
    /* Who called what and how it ended is the audit; the key material is not */
    UA_Boolean secret = carriesSecrets(server, &request->methodId);
    setArrayField(&map, "/InputArguments", secret ? NULL : request->inputArguments,
                  secret ? 0 : request->inputArgumentsSize, &UA_TYPES[UA_TYPES_VARIANT]);
    setArrayField(&map, "/OutputArguments", secret ? NULL : result->outputArguments,
                  secret ? 0 : result->outputArgumentsSize, &UA_TYPES[UA_TYPES_VARIANT]);
    /* 6.4.27: the SourceNode is the Object the Method resides on */
    auditEmit(server, UA_NS0ID_AUDITUPDATEMETHODEVENTTYPE, &request->objectId,
              "Attribute/Call", &session->clientUserIdOfSession,
              result->statusCode, true, &map);
}

void
auditNodeManagement(UA_Server *server, UA_Session *session, UA_UInt32 eventType,
                    const char *sourceName, const char *field,
                    const void *item, const UA_DataType *itemType,
                    UA_StatusCode res) {
    if(session == &server->adminSession)
        return;
    UA_KeyValueMap map = UA_KEYVALUEMAP_NULL;
    setArrayField(&map, field, item, 1, itemType);
    auditEmit(server, eventType, NULL, sourceName, &session->clientUserIdOfSession,
              res, false, &map);
}

void
auditTransferSubscription(UA_Server *server, UA_Session *session,
                          UA_StatusCode res) {
    UA_KeyValueMap map = UA_KEYVALUEMAP_NULL;
    setField(&map, "/SessionId", &session->sessionId, &UA_TYPES[UA_TYPES_NODEID]);
    /* 6.4.7: the SourceNode is the Session's SessionDiagnostics Object, which
     * carries the SessionId as its NodeId */
    auditEmit(server, UA_NS0ID_AUDITSESSIONEVENTTYPE, &session->sessionId,
              "Session/TransferSubscriptions", &session->clientUserIdOfSession,
              res, false, &map);
}

#endif /* UA_ENABLE_AUDITING */

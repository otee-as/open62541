/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 *    Copyright 2026 (c) OTee AS
 */

/* A DataSetReader in Error is revived by its own next DataSetMessage and is
 * watched again by its MessageReceiveTimeout (Part 14 §6.2.9.6), and a
 * DeltaFrame is applied by index (§7.2.4.5.6). Messages are handed to the
 * reader directly, under the fake clock, so no socket is involved. */

#include <open62541/server_config_default.h>
#include <open62541/server_pubsub.h>

#include "testing_clock.h"
#include "test_helpers.h"
#include "ua_server_internal.h"
#include "pubsub_test_helpers.h"
#include "ua_pubsub_internal.h"

#include <check.h>
#include <stdlib.h>

#define TIMEOUT_MS 200.0
#define FIELDS 2

static UA_Server *server = NULL;
static UA_NodeId connId, rgId, dsrId;
static UA_NodeId targets[FIELDS];

static void
addReader(UA_NodeId group, UA_UInt16 writerGroupId, UA_NodeId *out, UA_NodeId *vars) {
    UA_DataSetReaderConfig rc;
    memset(&rc, 0, sizeof(rc));
    rc.name = UA_STRING("Reader");
    rc.publisherId.idType = UA_PUBLISHERIDTYPE_UINT32;
    rc.publisherId.id.uint32 = 1;
    rc.writerGroupId = writerGroupId;
    rc.dataSetWriterId = 1;
    rc.messageReceiveTimeout = TIMEOUT_MS;
    UA_FieldMetaData fields[FIELDS];
    for(size_t i = 0; i < FIELDS; i++) {
        UA_FieldMetaData_init(&fields[i]);
        fields[i].dataType = UA_TYPES[UA_TYPES_INT32].typeId;
        fields[i].builtInType = UA_NS0ID_INT32;
        fields[i].valueRank = UA_VALUERANK_SCALAR;
    }
    rc.dataSetMetaData.fields = fields;
    rc.dataSetMetaData.fieldsSize = FIELDS;
    ck_assert_uint_eq(UA_STATUSCODE_GOOD,
                      UA_Server_addDataSetReader(server, group, &rc, out));

    UA_FieldTargetDataType tv[FIELDS];
    memset(tv, 0, sizeof(tv));
    for(size_t i = 0; i < FIELDS; i++) {
        UA_VariableAttributes attr = UA_VariableAttributes_default;
        UA_Int32 zero = 0;
        attr.dataType = UA_TYPES[UA_TYPES_INT32].typeId;
        attr.accessLevel = UA_ACCESSLEVELMASK_READ | UA_ACCESSLEVELMASK_WRITE;
        UA_Variant_setScalar(&attr.value, &zero, &UA_TYPES[UA_TYPES_INT32]);
        ck_assert_uint_eq(UA_STATUSCODE_GOOD,
            UA_Server_addVariableNode(server, UA_NODEID_NULL,
                                      UA_NS0ID(OBJECTSFOLDER), UA_NS0ID(HASCOMPONENT),
                                      UA_QUALIFIEDNAME(1, "Target"),
                                      UA_NS0ID(BASEDATAVARIABLETYPE),
                                      attr, NULL, &vars[i]));
        tv[i].attributeId = UA_ATTRIBUTEID_VALUE;
        tv[i].targetNodeId = vars[i];
    }
    ck_assert_uint_eq(UA_STATUSCODE_GOOD,
        UA_Server_DataSetReader_createTargetVariables(server, *out, FIELDS, tv));
}

static void
setup(void) {
    server = UA_Server_newForUnitTest();
    ck_assert(server != NULL);
    ck_assert_uint_eq(UA_STATUSCODE_GOOD, UA_Server_run_startup(server));

    UA_PubSubConnectionConfig cc;
    memset(&cc, 0, sizeof(cc));
    cc.name = UA_STRING("Connection");
    cc.transportProfileUri =
        UA_STRING("http://opcfoundation.org/UA-Profile/Transport/pubsub-udp-uadp");
    UA_NetworkAddressUrlDataType url =
        UA_PUBSUB_TEST_NETWORKADDRESSURL(UA_PUBSUB_TEST_UDP_MULTICAST_URL_4840);
    UA_Variant_setScalar(&cc.address, &url, &UA_TYPES[UA_TYPES_NETWORKADDRESSURLDATATYPE]);
    cc.publisherId.idType = UA_PUBLISHERIDTYPE_UINT32;
    cc.publisherId.id.uint32 = 2;
    ck_assert_uint_eq(UA_STATUSCODE_GOOD,
                      UA_Server_addPubSubConnection(server, &cc, &connId));

    UA_ReaderGroupConfig rgc;
    memset(&rgc, 0, sizeof(rgc));
    rgc.name = UA_STRING("Group");
    ck_assert_uint_eq(UA_STATUSCODE_GOOD,
                      UA_Server_addReaderGroup(server, connId, &rgc, &rgId));
    addReader(rgId, 1, &dsrId, targets);
}

static void
teardown(void) {
    UA_Server_run_shutdown(server);
    UA_Server_delete(server);
}

static UA_PubSubState
readerState(UA_NodeId id) {
    UA_PubSubState s = UA_PUBSUBSTATE_DISABLED;
    ck_assert_uint_eq(UA_STATUSCODE_GOOD, UA_Server_DataSetReader_getState(server, id, &s));
    return s;
}

static UA_Int32
targetValue(size_t i) {
    UA_Variant v;
    ck_assert_uint_eq(UA_STATUSCODE_GOOD, UA_Server_readValue(server, targets[i], &v));
    UA_Int32 x = *(UA_Int32*)v.data;
    UA_Variant_clear(&v);
    return x;
}

/* Offers @p group a NetworkMessage that carries @p msg from the first reader's
 * writer (PublisherId 1, WriterGroupId 1, DataSetWriterId 1). */
static void
offer(UA_NodeId group, UA_DataSetMessage *msg) {
    UA_NetworkMessage nm;
    memset(&nm, 0, sizeof(nm));
    nm.publisherIdEnabled = true;
    nm.publisherId.idType = UA_PUBLISHERIDTYPE_UINT32;
    nm.publisherId.id.uint32 = 1;
    nm.groupHeaderEnabled = true;
    nm.groupHeader.writerGroupIdEnabled = true;
    nm.groupHeader.writerGroupId = 1;
    nm.payloadHeaderEnabled = true;
    nm.messageCount = 1;
    nm.dataSetWriterIds[0] = 1;
    nm.payload.dataSetMessages = msg;
    lockServer(server);
    UA_PubSubManager *psm = getPSM(server);
    UA_ReaderGroup_process(psm, UA_ReaderGroup_find(psm, group), &nm);
    unlockServer(server);
}

static void
deliver(UA_DataSetMessage *msg) {
    offer(rgId, msg);
}

static void
deliverKeyFrame(UA_Int32 a, UA_Int32 b) {
    UA_DataValue f[FIELDS];
    UA_DataValue_init(&f[0]);
    UA_DataValue_init(&f[1]);
    UA_Variant_setScalar(&f[0].value, &a, &UA_TYPES[UA_TYPES_INT32]);
    UA_Variant_setScalar(&f[1].value, &b, &UA_TYPES[UA_TYPES_INT32]);
    f[0].hasValue = f[1].hasValue = true;
    UA_DataSetMessage m;
    memset(&m, 0, sizeof(m));
    m.header.dataSetMessageValid = true;
    m.header.dataSetMessageType = UA_DATASETMESSAGE_DATAKEYFRAME;
    m.fieldCount = FIELDS;
    m.data.keyFrameFields = f;
    deliver(&m);
}

static void
deliverEmpty(UA_DataSetMessageType type, UA_Boolean valid) {
    UA_DataSetMessage m;
    memset(&m, 0, sizeof(m));
    m.header.dataSetMessageValid = valid;
    m.header.dataSetMessageType = type;
    deliver(&m);
}

/* Lets @p ms pass on the fake clock and runs the timers that fall due. */
static void
silence(UA_UInt32 ms) {
    UA_fakeSleep(ms);
    UA_Server_run_iterate(server, false);
}

/* Enabled, then one key frame, then a timeout: the reader sits in Error. */
static void
intoError(void) {
    ck_assert_uint_eq(UA_STATUSCODE_GOOD, UA_Server_enableAllPubSubComponents(server));
    deliverKeyFrame(1, 2);
    ck_assert_int_eq(UA_PUBSUBSTATE_OPERATIONAL, readerState(dsrId));
    silence((UA_UInt32)TIMEOUT_MS + 50);
    ck_assert_int_eq(UA_PUBSUBSTATE_ERROR, readerState(dsrId));
}

START_TEST(AKeyFrameRevivesAndTheTimeoutWatchesAgain) {
    intoError();
    deliverKeyFrame(3, 4);
    ck_assert_int_eq(UA_PUBSUBSTATE_OPERATIONAL, readerState(dsrId));
    ck_assert_int_eq(3, targetValue(0));
    silence((UA_UInt32)TIMEOUT_MS + 50);
    ck_assert_int_eq(UA_PUBSUBSTATE_ERROR, readerState(dsrId));
} END_TEST

START_TEST(AKeepAliveRevivesWithoutDataAndTheTimeoutWatchesAgain) {
    intoError();
    deliverEmpty(UA_DATASETMESSAGE_KEEPALIVE, true);
    ck_assert_int_eq(UA_PUBSUBSTATE_OPERATIONAL, readerState(dsrId));
    /* no data applied: the target keeps the timeout's status (Table 80) */
    UA_Variant v;
    ck_assert_uint_eq(UA_STATUSCODE_BADNOCOMMUNICATION,
                      UA_Server_readValue(server, targets[0], &v));
    silence((UA_UInt32)TIMEOUT_MS + 50);
    ck_assert_int_eq(UA_PUBSUBSTATE_ERROR, readerState(dsrId));
} END_TEST

START_TEST(AKeepAliveResetsTheTimeout) {
    ck_assert_uint_eq(UA_STATUSCODE_GOOD, UA_Server_enableAllPubSubComponents(server));
    deliverKeyFrame(1, 2);
    for(int i = 0; i < 4; i++) {
        silence((UA_UInt32)(TIMEOUT_MS / 2));
        /* checked before the KeepAlive, which would revive a timed-out reader */
        ck_assert_int_eq(UA_PUBSUBSTATE_OPERATIONAL, readerState(dsrId));
        deliverEmpty(UA_DATASETMESSAGE_KEEPALIVE, true);
    }
} END_TEST

START_TEST(AnInvalidDataSetMessageDoesNotRevive) {
    intoError();
    deliverEmpty(UA_DATASETMESSAGE_DATAKEYFRAME, false);
    ck_assert_int_eq(UA_PUBSUBSTATE_ERROR, readerState(dsrId));
} END_TEST

START_TEST(AnUnsupportedMessageTypeDoesNotRevive) {
    intoError();
    deliverEmpty(UA_DATASETMESSAGE_EVENT, true);
    ck_assert_int_eq(UA_PUBSUBSTATE_ERROR, readerState(dsrId));
} END_TEST

static void
deliverDeltaFrame(UA_UInt16 index, UA_Int32 v) {
    UA_DataSetMessage_DeltaFrameField f;
    memset(&f, 0, sizeof(f));
    f.index = index;
    UA_Variant_setScalar(&f.value.value, &v, &UA_TYPES[UA_TYPES_INT32]);
    f.value.hasValue = true;
    UA_DataSetMessage m;
    memset(&m, 0, sizeof(m));
    m.header.dataSetMessageValid = true;
    m.header.dataSetMessageType = UA_DATASETMESSAGE_DATADELTAFRAME;
    m.fieldCount = 1;
    m.data.deltaFrameFields = &f;
    deliver(&m);
}

START_TEST(ADeltaFrameIsAppliedByIndex) {
    ck_assert_uint_eq(UA_STATUSCODE_GOOD, UA_Server_enableAllPubSubComponents(server));
    deliverKeyFrame(1, 2);
    deliverDeltaFrame(1, 9);
    ck_assert_int_eq(1, targetValue(0));
    ck_assert_int_eq(9, targetValue(1));
} END_TEST

START_TEST(ADeltaFrameIndexOutOfRangeIsSkipped) {
    ck_assert_uint_eq(UA_STATUSCODE_GOOD, UA_Server_enableAllPubSubComponents(server));
    deliverKeyFrame(1, 2);
    deliverDeltaFrame(FIELDS, 9);
    ck_assert_int_eq(1, targetValue(0));
    ck_assert_int_eq(2, targetValue(1));
} END_TEST

START_TEST(AKeyFrameOfAnotherFieldCountIsFailed) {
    ck_assert_uint_eq(UA_STATUSCODE_GOOD, UA_Server_enableAllPubSubComponents(server));
    deliverKeyFrame(1, 2);
    UA_Int32 x = 7;
    UA_DataValue f;
    UA_DataValue_init(&f);
    UA_Variant_setScalar(&f.value, &x, &UA_TYPES[UA_TYPES_INT32]);
    f.hasValue = true;
    UA_DataSetMessage m;
    memset(&m, 0, sizeof(m));
    m.header.dataSetMessageValid = true;
    m.header.dataSetMessageType = UA_DATASETMESSAGE_DATAKEYFRAME;
    m.fieldCount = 1;
    m.data.keyFrameFields = &f;
    deliver(&m);
    ck_assert_int_eq(1, targetValue(0));
    UA_DataSetReader *dsr = UA_DataSetReader_find(getPSM(server), dsrId);
    ck_assert_uint_eq(1, dsr->counters.failedMessages);
} END_TEST

START_TEST(AGroupGoesOperationalOnlyOnItsOwnTraffic) {
    UA_ReaderGroupConfig rgc;
    memset(&rgc, 0, sizeof(rgc));
    rgc.name = UA_STRING("Other");
    UA_NodeId other, otherReader, otherTargets[FIELDS];
    ck_assert_uint_eq(UA_STATUSCODE_GOOD,
                      UA_Server_addReaderGroup(server, connId, &rgc, &other));
    addReader(other, 2, &otherReader, otherTargets);
    ck_assert_uint_eq(UA_STATUSCODE_GOOD, UA_Server_enableAllPubSubComponents(server));
    /* the Connection offers every message to every group */
    UA_DataSetMessage m;
    memset(&m, 0, sizeof(m));
    m.header.dataSetMessageValid = true;
    m.header.dataSetMessageType = UA_DATASETMESSAGE_KEEPALIVE;
    offer(rgId, &m);
    offer(other, &m);
    UA_PubSubState s = UA_PUBSUBSTATE_DISABLED;
    ck_assert_uint_eq(UA_STATUSCODE_GOOD, UA_Server_ReaderGroup_getState(server, rgId, &s));
    ck_assert_int_eq(UA_PUBSUBSTATE_OPERATIONAL, s);
    ck_assert_uint_eq(UA_STATUSCODE_GOOD, UA_Server_ReaderGroup_getState(server, other, &s));
    ck_assert_int_eq(UA_PUBSUBSTATE_PREOPERATIONAL, s);
    ck_assert_int_eq(UA_PUBSUBSTATE_PREOPERATIONAL, readerState(otherReader));
} END_TEST

int main(void) {
    TCase *tc = tcase_create("Reader revival");
    tcase_add_checked_fixture(tc, setup, teardown);
    tcase_add_test(tc, AKeyFrameRevivesAndTheTimeoutWatchesAgain);
    tcase_add_test(tc, AKeepAliveRevivesWithoutDataAndTheTimeoutWatchesAgain);
    tcase_add_test(tc, AKeepAliveResetsTheTimeout);
    tcase_add_test(tc, AnInvalidDataSetMessageDoesNotRevive);
    tcase_add_test(tc, AnUnsupportedMessageTypeDoesNotRevive);
    tcase_add_test(tc, ADeltaFrameIsAppliedByIndex);
    tcase_add_test(tc, ADeltaFrameIndexOutOfRangeIsSkipped);
    tcase_add_test(tc, AKeyFrameOfAnotherFieldCountIsFailed);
    tcase_add_test(tc, AGroupGoesOperationalOnlyOnItsOwnTraffic);

    Suite *s = suite_create("PubSub DataSetReader revival");
    suite_add_tcase(s, tc);
    SRunner *sr = srunner_create(s);
    srunner_set_fork_status(sr, CK_NOFORK);
    srunner_run_all(sr, CK_NORMAL);
    int failed = srunner_ntests_failed(sr);
    srunner_free(sr);
    return (failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}

/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <cstdint>
#include <gtest/gtest.h>
#include <memory>
#include <string>
#include <vector>

#include "device_auth.h"
#include "device_manager_data_struct_3rd.h"
#include "dm_auth_context_cred.h"
#include "dm_auth_manager_base_3rd.h"
#include "dm_auth_message_processor_cred.h"
#include "dm_auth_state_cred.h"
#include "dm_auth_state_machine_cred.h"
#include "dm_constants_3rd.h"
#include "dm_crypto_3rd.h"
#include "dm_error_type_3rd.h"
#include "dm_log_3rd.h"
#include "dm_timer_3rd.h"
#include "hichain_auth_connector_3rd.h"
#include "json_object.h"
#include "softbus_connector_3rd.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace DistributedHardware {
namespace {
constexpr int32_t TEST_SESSION_ID = 100;
constexpr uint64_t TEST_LOGICAL_SESSION_ID = 12345;
constexpr int32_t TEST_CONN_DELAY_CLOSE_TIME = 15;
constexpr uint32_t SESSION_KEY_LENGTH_32 = 32;
constexpr uint32_t SESSION_KEY_LENGTH_INVALID = 513;
}

class AuthCredStatesTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();

    static std::shared_ptr<DmAuthCredContext> context_;
};

void AuthCredStatesTest::SetUpTestCase()
{
    LOGI("AuthCredStatesTest::SetUpTestCase");
    // HC_SUCCESS(0). hichain must be initialized, otherwise GetCredAuthInstance() returns nullptr.
    ASSERT_EQ(0, InitDeviceAuthService());
}

void AuthCredStatesTest::TearDownTestCase()
{
    LOGI("AuthCredStatesTest::TearDownTestCase");
    DestroyDeviceAuthService();
}

void AuthCredStatesTest::SetUp()
{
    context_ = std::make_shared<DmAuthCredContext>();
    context_->sessionId = TEST_SESSION_ID;
    context_->logicalSessionId = TEST_LOGICAL_SESSION_ID;
    context_->connDelayCloseTime = TEST_CONN_DELAY_CLOSE_TIME;
}

void AuthCredStatesTest::TearDown()
{
    if (context_ != nullptr && context_->authStateMachine != nullptr) {
        context_->authStateMachine->Stop();
    }
    context_ = nullptr;
}

std::shared_ptr<DmAuthCredContext> AuthCredStatesTest::context_;

/**
 * @tc.name: GetStateType_001
 * @tc.desc: Test GetStateType of the negotiate start states
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, GetStateType_001, TestSize.Level1)
{
    AuthCredSrcStartState srcStartState;
    EXPECT_EQ(srcStartState.GetStateType(), DmAuthStateType::CRED_AUTH_SRC_START_STATE);
    AuthSrcNegotiateStartState srcNegotiateState;
    EXPECT_EQ(srcNegotiateState.GetStateType(), DmAuthStateType::CRED_AUTH_SRC_NEGOTIATE_STATE);
    AuthSinkNegotiateStartState sinkNegotiateState;
    EXPECT_EQ(sinkNegotiateState.GetStateType(), DmAuthStateType::CRED_AUTH_SINK_NEGOTIATE_STATE);
}

/**
 * @tc.name: GetStateType_002
 * @tc.desc: Test GetStateType of the credential auth start states
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, GetStateType_002, TestSize.Level1)
{
    AuthSinkCredentialAuthStartState sinkCredentialAuthStartState;
    EXPECT_EQ(sinkCredentialAuthStartState.GetStateType(), DmAuthStateType::CRED_SINK_CREDENTIAL_AUTH_START_STATE);
    AuthSrcCredentialAuthStartState srcCredentialAuthStartState;
    EXPECT_EQ(srcCredentialAuthStartState.GetStateType(), DmAuthStateType::CRED_SRC_CREDENTIAL_AUTH_START_STATE);
    AuthSrcCredentialAuthMsgNegotiateState srcMsgNegotiateState;
    EXPECT_EQ(srcMsgNegotiateState.GetStateType(), DmAuthStateType::CRED_SRC_CREDENTIAL_AUTH_NEGOTIATE_STATE);
}

/**
 * @tc.name: GetStateType_003
 * @tc.desc: Test GetStateType of the done and negotiate sink states
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, GetStateType_003, TestSize.Level1)
{
    AuthSinkCredentialAuthMsgNegotiateState sinkMsgNegotiateState;
    EXPECT_EQ(sinkMsgNegotiateState.GetStateType(), DmAuthStateType::CRED_SINK_CREDENTIAL_AUTH_NEGOTIATE_STATE);
    AuthSrcCredentialAuthDoneState srcDoneState;
    EXPECT_EQ(srcDoneState.GetStateType(), DmAuthStateType::CRED_SRC_CREDENTIAL_AUTH_DONE_STATE);
    AuthSinkCredentialAuthDoneState sinkDoneState;
    EXPECT_EQ(sinkDoneState.GetStateType(), DmAuthStateType::CRED_SINK_CREDENTIAL_AUTH_DONE_STATE);
}

/**
 * @tc.name: GetStateType_004
 * @tc.desc: Test GetStateType of the sink and source finish states
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, GetStateType_004, TestSize.Level1)
{
    AuthCredSinkFinishState sinkFinishState;
    EXPECT_EQ(sinkFinishState.GetStateType(), DmAuthStateType::CRED_AUTH_SINK_FINISH_STATE);
    AuthCredSrcFinishState srcFinishState;
    EXPECT_EQ(srcFinishState.GetStateType(), DmAuthStateType::CRED_AUTH_SRC_FINISH_STATE);
}

/**
 * @tc.name: AuthCredSrcStartState_Action_001
 * @tc.desc: Test AuthCredSrcStartState Action with null context
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, AuthCredSrcStartState_Action_001, TestSize.Level1)
{
    AuthCredSrcStartState srcStartState;
    int32_t ret = srcStartState.Action(nullptr);
    EXPECT_EQ(ret, DM_OK);
}

/**
 * @tc.name: AuthCredSrcStartState_Action_002
 * @tc.desc: Test AuthCredSrcStartState Action with a valid context
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, AuthCredSrcStartState_Action_002, TestSize.Level1)
{
    AuthCredSrcStartState srcStartState;
    int32_t ret = srcStartState.Action(context_);
    EXPECT_EQ(ret, DM_OK);
}

/**
 * @tc.name: AuthSinkCredentialAuthStartState_Action_001
 * @tc.desc: Test AuthSinkCredentialAuthStartState Action with a valid context
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, AuthSinkCredentialAuthStartState_Action_001, TestSize.Level1)
{
    AuthSinkCredentialAuthStartState sinkCredentialAuthStartState;
    int32_t ret = sinkCredentialAuthStartState.Action(context_);
    EXPECT_EQ(ret, DM_OK);
}

/**
 * @tc.name: AuthSrcNegotiateStartState_Action_001
 * @tc.desc: Test AuthSrcNegotiateStartState Action with null context
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, AuthSrcNegotiateStartState_Action_001, TestSize.Level1)
{
    AuthSrcNegotiateStartState srcNegotiateState;
    int32_t ret = srcNegotiateState.Action(nullptr);
    EXPECT_EQ(ret, ERR_DM_POINT_NULL);
}

/**
 * @tc.name: AuthSrcNegotiateStartState_Action_002
 * @tc.desc: Test AuthSrcNegotiateStartState Action with null message processor
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, AuthSrcNegotiateStartState_Action_002, TestSize.Level1)
{
    context_->authMessageProcessor = nullptr;
    context_->softbusConnector = std::make_shared<SoftbusConnector3rd>();
    AuthSrcNegotiateStartState srcNegotiateState;
    int32_t ret = srcNegotiateState.Action(context_);
    EXPECT_EQ(ret, ERR_DM_POINT_NULL);
}

/**
 * @tc.name: AuthSrcNegotiateStartState_Action_003
 * @tc.desc: Test AuthSrcNegotiateStartState Action with null softbus connector
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, AuthSrcNegotiateStartState_Action_003, TestSize.Level1)
{
    context_->authMessageProcessor = std::make_shared<DmAuthMessageProcessorCred>();
    context_->softbusConnector = nullptr;
    AuthSrcNegotiateStartState srcNegotiateState;
    int32_t ret = srcNegotiateState.Action(context_);
    EXPECT_EQ(ret, ERR_DM_POINT_NULL);
}

/**
 * @tc.name: AuthSrcNegotiateStartState_Action_004
 * @tc.desc: Test AuthSrcNegotiateStartState Action with valid collaborators and no timer
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, AuthSrcNegotiateStartState_Action_004, TestSize.Level1)
{
    context_->authMessageProcessor = std::make_shared<DmAuthMessageProcessorCred>();
    context_->softbusConnector = std::make_shared<SoftbusConnector3rd>();
    context_->accesser.deviceId = "deviceIdTest";
    context_->accesser.accountId = "accountIdTest";
    context_->accesser.tokenId = 54321;
    AuthSrcNegotiateStartState srcNegotiateState;
    int32_t ret = srcNegotiateState.Action(context_);
    EXPECT_EQ(ret, DM_OK);
    EXPECT_EQ(context_->reply, ERR_DM_AUTH_REJECT);
    EXPECT_EQ(context_->accesser.deviceIdHash, Crypto3rd::GetUdidHash(context_->accesser.deviceId));
    EXPECT_EQ(context_->accesser.accountIdHash, Crypto3rd::GetAccountIdHash16(context_->accesser.accountId));
    EXPECT_EQ(context_->accesser.tokenIdHash, Crypto3rd::GetTokenIdHash(std::to_string(context_->accesser.tokenId)));
}

/**
 * @tc.name: AuthSrcNegotiateStartState_Action_005
 * @tc.desc: Test AuthSrcNegotiateStartState Action with a timer
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, AuthSrcNegotiateStartState_Action_005, TestSize.Level1)
{
    context_->authMessageProcessor = std::make_shared<DmAuthMessageProcessorCred>();
    context_->softbusConnector = std::make_shared<SoftbusConnector3rd>();
    context_->timer = std::make_shared<DmTimer3rd>();
    AuthSrcNegotiateStartState srcNegotiateState;
    int32_t ret = srcNegotiateState.Action(context_);
    EXPECT_EQ(ret, DM_OK);
    context_->timer->DeleteTimer(NEGOTIATE_TIMEOUT_TASK);
}

/**
 * @tc.name: AuthSinkNegotiateStartState_Action_001
 * @tc.desc: Test AuthSinkNegotiateStartState Action with null context
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, AuthSinkNegotiateStartState_Action_001, TestSize.Level1)
{
    AuthSinkNegotiateStartState sinkNegotiateState;
    int32_t ret = sinkNegotiateState.Action(nullptr);
    EXPECT_EQ(ret, ERR_DM_POINT_NULL);
}

/**
 * @tc.name: AuthSinkNegotiateStartState_Action_002
 * @tc.desc: Test AuthSinkNegotiateStartState Action with null timer
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, AuthSinkNegotiateStartState_Action_002, TestSize.Level1)
{
    context_->timer = nullptr;
    context_->authMessageProcessor = std::make_shared<DmAuthMessageProcessorCred>();
    context_->authStateMachine = std::make_shared<DmAuthStateMachineCred>(context_);
    AuthSinkNegotiateStartState sinkNegotiateState;
    int32_t ret = sinkNegotiateState.Action(context_);
    EXPECT_EQ(ret, ERR_DM_POINT_NULL);
}

/**
 * @tc.name: AuthSinkNegotiateStartState_Action_003
 * @tc.desc: Test AuthSinkNegotiateStartState Action with null message processor
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, AuthSinkNegotiateStartState_Action_003, TestSize.Level1)
{
    context_->timer = std::make_shared<DmTimer3rd>();
    context_->authMessageProcessor = nullptr;
    context_->authStateMachine = std::make_shared<DmAuthStateMachineCred>(context_);
    AuthSinkNegotiateStartState sinkNegotiateState;
    int32_t ret = sinkNegotiateState.Action(context_);
    EXPECT_EQ(ret, ERR_DM_POINT_NULL);
}

/**
 * @tc.name: AuthSinkNegotiateStartState_Action_004
 * @tc.desc: Test AuthSinkNegotiateStartState Action with null state machine
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, AuthSinkNegotiateStartState_Action_004, TestSize.Level1)
{
    context_->timer = std::make_shared<DmTimer3rd>();
    context_->authMessageProcessor = std::make_shared<DmAuthMessageProcessorCred>();
    context_->authStateMachine = nullptr;
    AuthSinkNegotiateStartState sinkNegotiateState;
    int32_t ret = sinkNegotiateState.Action(context_);
    EXPECT_EQ(ret, ERR_DM_POINT_NULL);
}

/**
 * @tc.name: AuthSinkNegotiateStartState_Action_005
 * @tc.desc: Test AuthSinkNegotiateStartState Action with valid collaborators
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, AuthSinkNegotiateStartState_Action_005, TestSize.Level1)
{
    context_->timer = std::make_shared<DmTimer3rd>();
    context_->authMessageProcessor = std::make_shared<DmAuthMessageProcessorCred>();
    context_->softbusConnector = std::make_shared<SoftbusConnector3rd>();
    context_->authStateMachine = std::make_shared<DmAuthStateMachineCred>(context_);
    context_->authStateMachine->Stop();
    AuthSinkNegotiateStartState sinkNegotiateState;
    int32_t ret = sinkNegotiateState.Action(context_);
    EXPECT_NE(ret, DM_OK);
    EXPECT_EQ(context_->reason, ret);
    context_->timer->DeleteTimer(AUTHENTICATE_TIMEOUT_TASK);
    context_->timer->DeleteTimer(WAIT_REQUEST_TIMEOUT_TASK);
}

/**
 * @tc.name: AuthSrcCredentialAuthStartState_Action_001
 * @tc.desc: Test AuthSrcCredentialAuthStartState Action with null context
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, AuthSrcCredentialAuthStartState_Action_001, TestSize.Level1)
{
    AuthSrcCredentialAuthStartState srcCredentialAuthStartState;
    int32_t ret = srcCredentialAuthStartState.Action(nullptr);
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

/**
 * @tc.name: AuthSrcCredentialAuthStartState_Action_002
 * @tc.desc: Test AuthSrcCredentialAuthStartState Action with null hichain connector
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, AuthSrcCredentialAuthStartState_Action_002, TestSize.Level1)
{
    context_->hiChainAuthConnector = nullptr;
    context_->authMessageProcessor = std::make_shared<DmAuthMessageProcessorCred>();
    context_->softbusConnector = std::make_shared<SoftbusConnector3rd>();
    context_->authStateMachine = std::make_shared<DmAuthStateMachineCred>(context_);
    context_->timer = std::make_shared<DmTimer3rd>();
    AuthSrcCredentialAuthStartState srcCredentialAuthStartState;
    int32_t ret = srcCredentialAuthStartState.Action(context_);
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

/**
 * @tc.name: AuthSrcCredentialAuthStartState_Action_003
 * @tc.desc: Test AuthSrcCredentialAuthStartState Action with null timer
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, AuthSrcCredentialAuthStartState_Action_003, TestSize.Level1)
{
    context_->hiChainAuthConnector = std::make_shared<HiChainAuthConnector3rd>();
    context_->authMessageProcessor = std::make_shared<DmAuthMessageProcessorCred>();
    context_->softbusConnector = std::make_shared<SoftbusConnector3rd>();
    context_->authStateMachine = std::make_shared<DmAuthStateMachineCred>(context_);
    context_->timer = nullptr;
    AuthSrcCredentialAuthStartState srcCredentialAuthStartState;
    int32_t ret = srcCredentialAuthStartState.Action(context_);
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

/**
 * @tc.name: AuthSrcCredentialAuthStartState_Action_004
 * @tc.desc: Test AuthSrcCredentialAuthStartState Action with valid collaborators
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, AuthSrcCredentialAuthStartState_Action_004, TestSize.Level1)
{
    context_->hiChainAuthConnector = std::make_shared<HiChainAuthConnector3rd>();
    context_->authMessageProcessor = std::make_shared<DmAuthMessageProcessorCred>();
    context_->softbusConnector = std::make_shared<SoftbusConnector3rd>();
    context_->authStateMachine = std::make_shared<DmAuthStateMachineCred>(context_);
    context_->timer = std::make_shared<DmTimer3rd>();
    AuthSrcCredentialAuthStartState srcCredentialAuthStartState;
    int32_t ret = srcCredentialAuthStartState.Action(context_);
    EXPECT_NE(ret, DM_OK);
}

/**
 * @tc.name: AuthSinkCredentialAuthMsgNegotiateState_Action_001
 * @tc.desc: Test AuthSinkCredentialAuthMsgNegotiateState Action with null context
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, AuthSinkCredentialAuthMsgNegotiateState_Action_001, TestSize.Level1)
{
    AuthSinkCredentialAuthMsgNegotiateState sinkMsgNegotiateState;
    int32_t ret = sinkMsgNegotiateState.Action(nullptr);
    EXPECT_EQ(ret, ERR_DM_POINT_NULL);
}

/**
 * @tc.name: AuthSinkCredentialAuthMsgNegotiateState_Action_002
 * @tc.desc: Test AuthSinkCredentialAuthMsgNegotiateState Action with null hichain connector
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, AuthSinkCredentialAuthMsgNegotiateState_Action_002, TestSize.Level1)
{
    context_->hiChainAuthConnector = nullptr;
    context_->authStateMachine = std::make_shared<DmAuthStateMachineCred>(context_);
    AuthSinkCredentialAuthMsgNegotiateState sinkMsgNegotiateState;
    int32_t ret = sinkMsgNegotiateState.Action(context_);
    EXPECT_EQ(ret, ERR_DM_POINT_NULL);
}

/**
 * @tc.name: AuthSinkCredentialAuthMsgNegotiateState_Action_003
 * @tc.desc: Test AuthSinkCredentialAuthMsgNegotiateState Action with null state machine
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, AuthSinkCredentialAuthMsgNegotiateState_Action_003, TestSize.Level1)
{
    context_->hiChainAuthConnector = std::make_shared<HiChainAuthConnector3rd>();
    context_->authStateMachine = nullptr;
    AuthSinkCredentialAuthMsgNegotiateState sinkMsgNegotiateState;
    int32_t ret = sinkMsgNegotiateState.Action(context_);
    EXPECT_EQ(ret, ERR_DM_POINT_NULL);
}

/**
 * @tc.name: AuthSinkCredentialAuthMsgNegotiateState_Action_004
 * @tc.desc: Test AuthSinkCredentialAuthMsgNegotiateState Action with transmit data
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, AuthSinkCredentialAuthMsgNegotiateState_Action_004, TestSize.Level1)
{
    context_->hiChainAuthConnector = std::make_shared<HiChainAuthConnector3rd>();
    context_->authStateMachine = std::make_shared<DmAuthStateMachineCred>(context_);
    context_->transmitData = "transmitDataTest";
    AuthSinkCredentialAuthMsgNegotiateState sinkMsgNegotiateState;
    int32_t ret = sinkMsgNegotiateState.Action(context_);
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

/**
 * @tc.name: AuthSinkCredentialAuthMsgNegotiateState_Action_005
 * @tc.desc: Test AuthSinkCredentialAuthMsgNegotiateState Action without transmit data
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, AuthSinkCredentialAuthMsgNegotiateState_Action_005, TestSize.Level1)
{
    context_->hiChainAuthConnector = std::make_shared<HiChainAuthConnector3rd>();
    context_->authStateMachine = std::make_shared<DmAuthStateMachineCred>(context_);
    context_->authStateMachine->Stop();
    AuthSinkCredentialAuthMsgNegotiateState sinkMsgNegotiateState;
    int32_t ret = sinkMsgNegotiateState.Action(context_);
    EXPECT_EQ(ret, DM_OK);
}

/**
 * @tc.name: AuthSrcCredentialAuthMsgNegotiateState_Action_001
 * @tc.desc: Test AuthSrcCredentialAuthMsgNegotiateState Action with null context
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, AuthSrcCredentialAuthMsgNegotiateState_Action_001, TestSize.Level1)
{
    AuthSrcCredentialAuthMsgNegotiateState srcMsgNegotiateState;
    int32_t ret = srcMsgNegotiateState.Action(nullptr);
    EXPECT_EQ(ret, ERR_DM_POINT_NULL);
}

/**
 * @tc.name: AuthSrcCredentialAuthMsgNegotiateState_Action_002
 * @tc.desc: Test AuthSrcCredentialAuthMsgNegotiateState Action with null hichain connector
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, AuthSrcCredentialAuthMsgNegotiateState_Action_002, TestSize.Level1)
{
    context_->hiChainAuthConnector = nullptr;
    context_->authStateMachine = std::make_shared<DmAuthStateMachineCred>(context_);
    AuthSrcCredentialAuthMsgNegotiateState srcMsgNegotiateState;
    int32_t ret = srcMsgNegotiateState.Action(context_);
    EXPECT_EQ(ret, ERR_DM_POINT_NULL);
}

/**
 * @tc.name: AuthSrcCredentialAuthMsgNegotiateState_Action_003
 * @tc.desc: Test AuthSrcCredentialAuthMsgNegotiateState Action with null state machine
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, AuthSrcCredentialAuthMsgNegotiateState_Action_003, TestSize.Level1)
{
    context_->hiChainAuthConnector = std::make_shared<HiChainAuthConnector3rd>();
    context_->authStateMachine = nullptr;
    AuthSrcCredentialAuthMsgNegotiateState srcMsgNegotiateState;
    int32_t ret = srcMsgNegotiateState.Action(context_);
    EXPECT_EQ(ret, ERR_DM_POINT_NULL);
}

/**
 * @tc.name: AuthSrcCredentialAuthMsgNegotiateState_Action_004
 * @tc.desc: Test AuthSrcCredentialAuthMsgNegotiateState Action with transmit data
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, AuthSrcCredentialAuthMsgNegotiateState_Action_004, TestSize.Level1)
{
    context_->hiChainAuthConnector = std::make_shared<HiChainAuthConnector3rd>();
    context_->authStateMachine = std::make_shared<DmAuthStateMachineCred>(context_);
    context_->transmitData = "transmitDataTest";
    AuthSrcCredentialAuthMsgNegotiateState srcMsgNegotiateState;
    int32_t ret = srcMsgNegotiateState.Action(context_);
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

/**
 * @tc.name: AuthSrcCredentialAuthMsgNegotiateState_Action_005
 * @tc.desc: Test AuthSrcCredentialAuthMsgNegotiateState Action without transmit data
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, AuthSrcCredentialAuthMsgNegotiateState_Action_005, TestSize.Level1)
{
    context_->hiChainAuthConnector = std::make_shared<HiChainAuthConnector3rd>();
    context_->authStateMachine = std::make_shared<DmAuthStateMachineCred>(context_);
    context_->authStateMachine->Stop();
    AuthSrcCredentialAuthMsgNegotiateState srcMsgNegotiateState;
    int32_t ret = srcMsgNegotiateState.Action(context_);
    EXPECT_EQ(ret, DM_OK);
}

/**
 * @tc.name: AuthSrcCredentialAuthDoneState_Action_001
 * @tc.desc: Test AuthSrcCredentialAuthDoneState Action with null context
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, AuthSrcCredentialAuthDoneState_Action_001, TestSize.Level1)
{
    AuthSrcCredentialAuthDoneState srcDoneState;
    int32_t ret = srcDoneState.Action(nullptr);
    EXPECT_EQ(ret, ERR_DM_POINT_NULL);
}

/**
 * @tc.name: AuthSrcCredentialAuthDoneState_Action_002
 * @tc.desc: Test AuthSrcCredentialAuthDoneState Action with null message processor
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, AuthSrcCredentialAuthDoneState_Action_002, TestSize.Level1)
{
    context_->authMessageProcessor = nullptr;
    context_->softbusConnector = std::make_shared<SoftbusConnector3rd>();
    AuthSrcCredentialAuthDoneState srcDoneState;
    int32_t ret = srcDoneState.Action(context_);
    EXPECT_EQ(ret, ERR_DM_POINT_NULL);
}

/**
 * @tc.name: AuthSrcCredentialAuthDoneState_Action_003
 * @tc.desc: Test AuthSrcCredentialAuthDoneState Action with null softbus connector
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, AuthSrcCredentialAuthDoneState_Action_003, TestSize.Level1)
{
    context_->authMessageProcessor = std::make_shared<DmAuthMessageProcessorCred>();
    context_->softbusConnector = nullptr;
    AuthSrcCredentialAuthDoneState srcDoneState;
    int32_t ret = srcDoneState.Action(context_);
    EXPECT_EQ(ret, ERR_DM_POINT_NULL);
}

/**
 * @tc.name: AuthSrcCredentialAuthDoneState_Action_004
 * @tc.desc: Test AuthSrcCredentialAuthDoneState Action with valid collaborators
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, AuthSrcCredentialAuthDoneState_Action_004, TestSize.Level1)
{
    context_->authMessageProcessor = std::make_shared<DmAuthMessageProcessorCred>();
    context_->softbusConnector = std::make_shared<SoftbusConnector3rd>();
    AuthSrcCredentialAuthDoneState srcDoneState;
    int32_t ret = srcDoneState.Action(context_);
    EXPECT_NE(ret, DM_OK);
    EXPECT_EQ(context_->reply, DM_OK);
    EXPECT_EQ(context_->reason, DM_OK);
}

/**
 * @tc.name: AuthSinkCredentialAuthDoneState_Action_001
 * @tc.desc: Test AuthSinkCredentialAuthDoneState Action resets reply and reason
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, AuthSinkCredentialAuthDoneState_Action_001, TestSize.Level1)
{
    context_->reply = ERR_DM_FAILED;
    context_->reason = ERR_DM_FAILED;
    AuthSinkCredentialAuthDoneState sinkDoneState;
    int32_t ret = sinkDoneState.Action(context_);
    EXPECT_EQ(ret, DM_OK);
    EXPECT_EQ(context_->reply, DM_OK);
    EXPECT_EQ(context_->reason, DM_OK);
}

/**
 * @tc.name: AuthSinkCredentialAuthDoneState_Action_002
 * @tc.desc: Test AuthSinkCredentialAuthDoneState Action with a default context
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, AuthSinkCredentialAuthDoneState_Action_002, TestSize.Level1)
{
    std::shared_ptr<DmAuthCredContext> context = std::make_shared<DmAuthCredContext>();
    AuthSinkCredentialAuthDoneState sinkDoneState;
    int32_t ret = sinkDoneState.Action(context);
    EXPECT_EQ(ret, DM_OK);
    EXPECT_EQ(context->reply, DM_OK);
    EXPECT_EQ(context->reason, DM_OK);
}

/**
 * @tc.name: AuthCredSinkFinishState_Action_001
 * @tc.desc: Test AuthCredSinkFinishState Action with null context
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, AuthCredSinkFinishState_Action_001, TestSize.Level1)
{
    AuthCredSinkFinishState sinkFinishState;
    int32_t ret = sinkFinishState.Action(nullptr);
    EXPECT_EQ(ret, ERR_DM_POINT_NULL);
}

/**
 * @tc.name: AuthCredSinkFinishState_Action_002
 * @tc.desc: Test AuthCredSinkFinishState Action waits session key with null state machine
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, AuthCredSinkFinishState_Action_002, TestSize.Level1)
{
    context_->sessionKeyReceived.store(false);
    context_->state = static_cast<int32_t>(DmAuthStateType::CRED_SINK_CREDENTIAL_AUTH_NEGOTIATE_STATE);
    context_->authStateMachine = nullptr;
    AuthCredSinkFinishState sinkFinishState;
    int32_t ret = sinkFinishState.Action(context_);
    EXPECT_EQ(ret, ERR_DM_POINT_NULL);
}

/**
 * @tc.name: AuthCredSinkFinishState_Action_003
 * @tc.desc: Test AuthCredSinkFinishState Action waits session key with a valid state machine
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, AuthCredSinkFinishState_Action_003, TestSize.Level1)
{
    context_->sessionKeyReceived.store(false);
    context_->state = static_cast<int32_t>(DmAuthStateType::CRED_SINK_CREDENTIAL_AUTH_NEGOTIATE_STATE);
    context_->authStateMachine = std::make_shared<DmAuthStateMachineCred>(context_);
    context_->authStateMachine->Stop();
    AuthCredSinkFinishState sinkFinishState;
    int32_t ret = sinkFinishState.Action(context_);
    EXPECT_EQ(ret, DM_OK);
    EXPECT_EQ(context_->state, static_cast<int32_t>(DmAuthStateType::CRED_AUTH_SINK_FINISH_STATE));
}

/**
 * @tc.name: AuthCredSinkFinishState_Action_004
 * @tc.desc: Test AuthCredSinkFinishState Action with a failed reason
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, AuthCredSinkFinishState_Action_004, TestSize.Level1)
{
    context_->reason = ERR_DM_FAILED;
    context_->sessionKeyReceived.store(false);
    context_->state = static_cast<int32_t>(DmAuthStateType::CRED_SINK_CREDENTIAL_AUTH_NEGOTIATE_STATE);
    context_->authStateMachine = nullptr;
    AuthCredSinkFinishState sinkFinishState;
    int32_t ret = sinkFinishState.Action(context_);
    EXPECT_EQ(ret, DM_OK);
    EXPECT_EQ(context_->state, static_cast<int32_t>(DmAuthStateType::CRED_AUTH_SINK_FINISH_STATE));
}

/**
 * @tc.name: AuthCredSinkFinishState_Action_005
 * @tc.desc: Test AuthCredSinkFinishState Action invokes the clean notify callback
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, AuthCredSinkFinishState_Action_005, TestSize.Level1)
{
    context_->sessionKeyReceived.store(true);
    int32_t callCount = 0;
    uint64_t logicalSessionId = 0;
    int32_t connDelayCloseTime = 0;
    context_->cleanNotifyCallback = [&callCount, &logicalSessionId, &connDelayCloseTime](
        uint64_t logicalId, int32_t closeTime, const ProcessInfo3rd &info) {
        (void)info;
        callCount++;
        logicalSessionId = logicalId;
        connDelayCloseTime = closeTime;
    };
    AuthCredSinkFinishState sinkFinishState;
    int32_t ret = sinkFinishState.Action(context_);
    EXPECT_EQ(ret, DM_OK);
    EXPECT_EQ(callCount, 1);
    EXPECT_EQ(logicalSessionId, TEST_LOGICAL_SESSION_ID);
    EXPECT_EQ(connDelayCloseTime, TEST_CONN_DELAY_CLOSE_TIME);
}

/**
 * @tc.name: AuthCredSinkFinishState_Action_006
 * @tc.desc: Test AuthCredSinkFinishState Action skips waiting when session key is received
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, AuthCredSinkFinishState_Action_006, TestSize.Level1)
{
    context_->sessionKeyReceived.store(true);
    context_->state = static_cast<int32_t>(DmAuthStateType::CRED_SINK_CREDENTIAL_AUTH_NEGOTIATE_STATE);
    context_->authStateMachine = std::make_shared<DmAuthStateMachineCred>(context_);
    context_->authStateMachine->Stop();
    AuthCredSinkFinishState sinkFinishState;
    int32_t ret = sinkFinishState.Action(context_);
    EXPECT_EQ(ret, DM_OK);
    EXPECT_EQ(context_->state, static_cast<int32_t>(DmAuthStateType::CRED_AUTH_SINK_FINISH_STATE));
}

/**
 * @tc.name: AuthCredSrcFinishState_Action_001
 * @tc.desc: Test AuthCredSrcFinishState Action with null context
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, AuthCredSrcFinishState_Action_001, TestSize.Level1)
{
    AuthCredSrcFinishState srcFinishState;
    int32_t ret = srcFinishState.Action(nullptr);
    EXPECT_EQ(ret, ERR_DM_POINT_NULL);
}

/**
 * @tc.name: AuthCredSrcFinishState_Action_002
 * @tc.desc: Test AuthCredSrcFinishState Action with a successful reason
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, AuthCredSrcFinishState_Action_002, TestSize.Level1)
{
    context_->reason = DM_OK;
    AuthCredSrcFinishState srcFinishState;
    int32_t ret = srcFinishState.Action(context_);
    EXPECT_EQ(ret, DM_OK);
    EXPECT_EQ(context_->state, static_cast<int32_t>(DmAuthStateType::CRED_AUTH_SRC_FINISH_STATE));
    EXPECT_EQ(context_->connDelayCloseTime, TEST_CONN_DELAY_CLOSE_TIME);
}

/**
 * @tc.name: AuthCredSrcFinishState_Action_003
 * @tc.desc: Test AuthCredSrcFinishState Action with a failed reason
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, AuthCredSrcFinishState_Action_003, TestSize.Level1)
{
    context_->direction = DM_AUTH_CRED_SOURCE;
    context_->reason = ERR_DM_FAILED;
    context_->authMessageProcessor = std::make_shared<DmAuthMessageProcessorCred>();
    context_->softbusConnector = std::make_shared<SoftbusConnector3rd>();
    context_->authStateMachine = std::make_shared<DmAuthStateMachineCred>(context_);
    context_->authStateMachine->Stop();
    int32_t callCount = 0;
    int32_t connDelayCloseTime = -1;
    context_->cleanNotifyCallback = [&callCount, &connDelayCloseTime](
        uint64_t logicalId, int32_t closeTime, const ProcessInfo3rd &info) {
        (void)logicalId;
        (void)info;
        callCount++;
        connDelayCloseTime = closeTime;
    };
    AuthCredSrcFinishState srcFinishState;
    int32_t ret = srcFinishState.Action(context_);
    EXPECT_EQ(ret, DM_OK);
    EXPECT_EQ(callCount, 1);
    EXPECT_EQ(connDelayCloseTime, 0);
    EXPECT_EQ(context_->connDelayCloseTime, 0);
}

/**
 * @tc.name: AuthCredSrcFinishState_Action_004
 * @tc.desc: Test AuthCredSrcFinishState Action invokes the callback with delay close time
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, AuthCredSrcFinishState_Action_004, TestSize.Level1)
{
    context_->direction = DM_AUTH_CRED_SOURCE;
    context_->reason = DM_OK;
    context_->authMessageProcessor = std::make_shared<DmAuthMessageProcessorCred>();
    context_->softbusConnector = std::make_shared<SoftbusConnector3rd>();
    context_->authStateMachine = std::make_shared<DmAuthStateMachineCred>(context_);
    int32_t callCount = 0;
    uint64_t logicalSessionId = 0;
    int32_t connDelayCloseTime = -1;
    context_->cleanNotifyCallback = [&callCount, &logicalSessionId, &connDelayCloseTime](
        uint64_t logicalId, int32_t closeTime, const ProcessInfo3rd &info) {
        (void)info;
        callCount++;
        logicalSessionId = logicalId;
        connDelayCloseTime = closeTime;
    };
    AuthCredSrcFinishState srcFinishState;
    int32_t ret = srcFinishState.Action(context_);
    EXPECT_EQ(ret, DM_OK);
    EXPECT_EQ(callCount, 1);
    EXPECT_EQ(logicalSessionId, TEST_LOGICAL_SESSION_ID);
    EXPECT_EQ(connDelayCloseTime, TEST_CONN_DELAY_CLOSE_TIME);
}

/**
 * @tc.name: GetTaskTimeout_001
 * @tc.desc: Test GetTaskTimeout with null task name
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, GetTaskTimeout_001, TestSize.Level1)
{
    int32_t ret = DmAuthStateCred::GetTaskTimeout(context_, nullptr, TEST_CONN_DELAY_CLOSE_TIME);
    EXPECT_EQ(ret, ERR_DM_POINT_NULL);
}

/**
 * @tc.name: GetTaskTimeout_002
 * @tc.desc: Test GetTaskTimeout with the authenticate task
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, GetTaskTimeout_002, TestSize.Level1)
{
    int32_t ret = DmAuthStateCred::GetTaskTimeout(context_, AUTHENTICATE_TIMEOUT_TASK, TEST_CONN_DELAY_CLOSE_TIME);
    EXPECT_EQ(ret, CLONE_AUTHENTICATE_TIMEOUT);
}

/**
 * @tc.name: GetTaskTimeout_003
 * @tc.desc: Test GetTaskTimeout with the negotiate task
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, GetTaskTimeout_003, TestSize.Level1)
{
    int32_t ret = DmAuthStateCred::GetTaskTimeout(context_, NEGOTIATE_TIMEOUT_TASK, TEST_CONN_DELAY_CLOSE_TIME);
    EXPECT_EQ(ret, CLONE_NEGOTIATE_TIMEOUT);
}

/**
 * @tc.name: GetTaskTimeout_004
 * @tc.desc: Test GetTaskTimeout with the confirm and add tasks
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, GetTaskTimeout_004, TestSize.Level1)
{
    int32_t ret = DmAuthStateCred::GetTaskTimeout(context_, CONFIRM_TIMEOUT_TASK, TEST_CONN_DELAY_CLOSE_TIME);
    EXPECT_EQ(ret, CLONE_CONFIRM_TIMEOUT);
    ret = DmAuthStateCred::GetTaskTimeout(context_, ADD_TIMEOUT_TASK, TEST_CONN_DELAY_CLOSE_TIME);
    EXPECT_EQ(ret, CLONE_ADD_TIMEOUT);
}

/**
 * @tc.name: GetTaskTimeout_005
 * @tc.desc: Test GetTaskTimeout with the wait negotiate and wait request tasks
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, GetTaskTimeout_005, TestSize.Level1)
{
    int32_t ret = DmAuthStateCred::GetTaskTimeout(context_, WAIT_NEGOTIATE_TIMEOUT_TASK, TEST_CONN_DELAY_CLOSE_TIME);
    EXPECT_EQ(ret, CLONE_WAIT_NEGOTIATE_TIMEOUT);
    ret = DmAuthStateCred::GetTaskTimeout(context_, WAIT_REQUEST_TIMEOUT_TASK, TEST_CONN_DELAY_CLOSE_TIME);
    EXPECT_EQ(ret, CLONE_WAIT_REQUEST_TIMEOUT);
}

/**
 * @tc.name: GetTaskTimeout_006
 * @tc.desc: Test GetTaskTimeout with the pin auth and session heartbeat tasks
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, GetTaskTimeout_006, TestSize.Level1)
{
    int32_t ret = DmAuthStateCred::GetTaskTimeout(context_, WAIT_PIN_AUTH_TIMEOUT_TASK, TEST_CONN_DELAY_CLOSE_TIME);
    EXPECT_EQ(ret, CLONE_PIN_AUTH_TIMEOUT);
    ret = DmAuthStateCred::GetTaskTimeout(context_, SESSION_HEARTBEAT_TIMEOUT_TASK, TEST_CONN_DELAY_CLOSE_TIME);
    EXPECT_EQ(ret, CLONE_SESSION_HEARTBEAT_TIMEOUT);
}

/**
 * @tc.name: GetTaskTimeout_007
 * @tc.desc: Test GetTaskTimeout with an unknown task name
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, GetTaskTimeout_007, TestSize.Level1)
{
    int32_t ret = DmAuthStateCred::GetTaskTimeout(context_, "unknownTaskName", TEST_CONN_DELAY_CLOSE_TIME);
    EXPECT_EQ(ret, TEST_CONN_DELAY_CLOSE_TIME);
}

/**
 * @tc.name: GetSysTimeMs_001
 * @tc.desc: Test GetSysTimeMs returns a positive system time
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, GetSysTimeMs_001, TestSize.Level1)
{
    uint64_t ret = DmAuthStateCred::GetSysTimeMs();
    EXPECT_GT(ret, 0);
}

/**
 * @tc.name: HandleAuthenticateTimeout_001
 * @tc.desc: Test HandleAuthenticateTimeout sets the timeout reason
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, HandleAuthenticateTimeout_001, TestSize.Level1)
{
    context_->direction = DM_AUTH_CRED_SOURCE;
    context_->reason = DM_OK;
    context_->authMessageProcessor = std::make_shared<DmAuthMessageProcessorCred>();
    context_->softbusConnector = std::make_shared<SoftbusConnector3rd>();
    context_->timer = std::make_shared<DmTimer3rd>();
    context_->authStateMachine = std::make_shared<DmAuthStateMachineCred>(context_);
    context_->authStateMachine->Stop();
    DmAuthStateCred::HandleAuthenticateTimeout(context_, std::string(AUTHENTICATE_TIMEOUT_TASK));
    EXPECT_EQ(context_->reason, ERR_DM_TIME_OUT);
}

/**
 * @tc.name: QueryCredential_001
 * @tc.desc: Test QueryCredential with null context
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, QueryCredential_001, TestSize.Level1)
{
    AuthSrcNegotiateStartState state;
    int32_t ret = state.QueryCredential(nullptr);
    EXPECT_EQ(ret, ERR_DM_POINT_NULL);
}

/**
 * @tc.name: QueryCredential_002
 * @tc.desc: Test QueryCredential with null hichain connector
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, QueryCredential_002, TestSize.Level1)
{
    context_->hiChainAuthConnector = nullptr;
    AuthSrcNegotiateStartState state;
    int32_t ret = state.QueryCredential(context_);
    EXPECT_EQ(ret, ERR_DM_POINT_NULL);
}

/**
 * @tc.name: QueryCredential_003
 * @tc.desc: Test QueryCredential with an account unrelated credential type
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, QueryCredential_003, TestSize.Level1)
{
    context_->direction = DM_AUTH_CRED_SOURCE;
    context_->hiChainAuthConnector = std::make_shared<HiChainAuthConnector3rd>();
    context_->accesser.credType = DM_AUTH_CREDENTIAL_ACCOUNT_UNRELATED;
    AuthSrcNegotiateStartState state;
    int32_t ret = state.QueryCredential(context_);
    EXPECT_EQ(ret, ERR_DM_QUERY_CREDENTIAL_FAILED);
}

/**
 * @tc.name: QueryCredential_004
 * @tc.desc: Test QueryCredential with an account related credential type
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, QueryCredential_004, TestSize.Level1)
{
    context_->direction = DM_AUTH_CRED_SOURCE;
    context_->hiChainAuthConnector = std::make_shared<HiChainAuthConnector3rd>();
    context_->accesser.credType = DM_AUTH_CREDENTIAL_ACCOUNT_RELATED;
    context_->accesser.userId = TEST_SESSION_ID;
    AuthSrcNegotiateStartState state;
    int32_t ret = state.QueryCredential(context_);
    EXPECT_EQ(ret, ERR_DM_QUERY_CREDENTIAL_FAILED);
}

/**
 * @tc.name: BuildTrustDeviceInfos_001
 * @tc.desc: Test BuildTrustDeviceInfos with null context
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, BuildTrustDeviceInfos_001, TestSize.Level1)
{
    std::vector<TrustDeviceInfo3rd> deviceInfos;
    AuthCredSinkFinishState state;
    state.BuildTrustDeviceInfos(nullptr, deviceInfos);
    EXPECT_TRUE(deviceInfos.empty());
}

/**
 * @tc.name: BuildTrustDeviceInfos_002
 * @tc.desc: Test BuildTrustDeviceInfos with a failed reason
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, BuildTrustDeviceInfos_002, TestSize.Level1)
{
    context_->reason = ERR_DM_FAILED;
    context_->direction = DM_AUTH_CRED_SOURCE;
    context_->accesser.sessionKey = std::vector<unsigned char>(SESSION_KEY_LENGTH_32, 'k');
    std::vector<TrustDeviceInfo3rd> deviceInfos;
    AuthCredSinkFinishState state;
    state.BuildTrustDeviceInfos(context_, deviceInfos);
    EXPECT_TRUE(deviceInfos.empty());
}

/**
 * @tc.name: BuildTrustDeviceInfos_003
 * @tc.desc: Test BuildTrustDeviceInfos with an empty session key
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, BuildTrustDeviceInfos_003, TestSize.Level1)
{
    context_->reason = DM_OK;
    context_->direction = DM_AUTH_CRED_SOURCE;
    std::vector<TrustDeviceInfo3rd> deviceInfos;
    AuthCredSinkFinishState state;
    state.BuildTrustDeviceInfos(context_, deviceInfos);
    EXPECT_TRUE(deviceInfos.empty());
}

/**
 * @tc.name: BuildTrustDeviceInfos_004
 * @tc.desc: Test BuildTrustDeviceInfos with a valid session key
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, BuildTrustDeviceInfos_004, TestSize.Level1)
{
    context_->reason = DM_OK;
    context_->direction = DM_AUTH_CRED_SOURCE;
    context_->accesser.businessName = "businessNameTest";
    context_->accesser.sessionKey = std::vector<unsigned char>(SESSION_KEY_LENGTH_32, 'k');
    context_->accessee.deviceIdHash = "deviceIdHashTest";
    context_->accessee.userId = TEST_SESSION_ID;
    std::vector<TrustDeviceInfo3rd> deviceInfos;
    AuthCredSinkFinishState state;
    state.BuildTrustDeviceInfos(context_, deviceInfos);
    ASSERT_EQ(deviceInfos.size(), 1);
    EXPECT_EQ(deviceInfos[0].trustDeviceId, "deviceIdHashTest");
    EXPECT_EQ(deviceInfos[0].businessName, "businessNameTest");
    EXPECT_EQ(deviceInfos[0].userId, TEST_SESSION_ID);
    ASSERT_NE(deviceInfos[0].sessionKey.key, nullptr);
    EXPECT_EQ(deviceInfos[0].sessionKey.keyLen, SESSION_KEY_LENGTH_32);
    free(deviceInfos[0].sessionKey.key);
    deviceInfos[0].sessionKey.key = nullptr;
}

/**
 * @tc.name: BuildTrustDeviceInfos_005
 * @tc.desc: Test BuildTrustDeviceInfos with an overlength session key
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, BuildTrustDeviceInfos_005, TestSize.Level1)
{
    context_->reason = DM_OK;
    context_->direction = DM_AUTH_CRED_SOURCE;
    context_->accesser.sessionKey = std::vector<unsigned char>(SESSION_KEY_LENGTH_INVALID, 'k');
    std::vector<TrustDeviceInfo3rd> deviceInfos;
    AuthCredSinkFinishState state;
    state.BuildTrustDeviceInfos(context_, deviceInfos);
    EXPECT_TRUE(deviceInfos.empty());
}

/**
 * @tc.name: CheckOpenId_001
 * @tc.desc: Test CheckOpenId with an empty open id hash
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, CheckOpenId_001, TestSize.Level1)
{
    context_->accesser.openIdHash = "";
    JsonObject item("{\"credId\":\"credIdTest\"}");
    AuthSrcNegotiateStartState state;
    bool ret = state.CheckOpenId(context_, item);
    EXPECT_TRUE(ret);
}

/**
 * @tc.name: CheckOpenId_002
 * @tc.desc: Test CheckOpenId with an item which has no extend info
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, CheckOpenId_002, TestSize.Level1)
{
    context_->accesser.openIdHash = "openIdHashTest";
    JsonObject item("{\"credId\":\"credIdTest\"}");
    AuthSrcNegotiateStartState state;
    bool ret = state.CheckOpenId(context_, item);
    EXPECT_FALSE(ret);
}

/**
 * @tc.name: CheckOpenId_003
 * @tc.desc: Test CheckOpenId with a matched open id hash
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, CheckOpenId_003, TestSize.Level1)
{
    context_->accesser.openIdHash = Crypto3rd::Sha256("openIdTest").substr(0, DM_OPENID_HASH_LEN);
    JsonObject item("{\"extendInfo\":\"{\\\"openId\\\":\\\"openIdTest\\\"}\"}");
    AuthSrcNegotiateStartState state;
    bool ret = state.CheckOpenId(context_, item);
    EXPECT_TRUE(ret);
}

/**
 * @tc.name: CheckOpenId_004
 * @tc.desc: Test CheckOpenId with an unmatched open id hash
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, CheckOpenId_004, TestSize.Level1)
{
    context_->accesser.openIdHash = Crypto3rd::Sha256("otherOpenId").substr(0, DM_OPENID_HASH_LEN);
    JsonObject item("{\"extendInfo\":\"{\\\"openId\\\":\\\"openIdTest\\\"}\"}");
    AuthSrcNegotiateStartState state;
    bool ret = state.CheckOpenId(context_, item);
    EXPECT_FALSE(ret);
}

/**
 * @tc.name: CheckOpenId_005
 * @tc.desc: Test CheckOpenId with a discarded extend info
 * @tc.type: FUNC
 */
HWTEST_F(AuthCredStatesTest, CheckOpenId_005, TestSize.Level1)
{
    context_->accesser.openIdHash = "openIdHashTest";
    JsonObject item("{\"extendInfo\":\"invalidJson\"}");
    AuthSrcNegotiateStartState state;
    bool ret = state.CheckOpenId(context_, item);
    EXPECT_FALSE(ret);
}

} // namespace DistributedHardware
} // namespace OHOS

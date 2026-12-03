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

#include <cstring>
#include <gtest/gtest.h>
#include <memory>

#include "device_auth.h"
#include "device_manager_data_struct_3rd.h"
#include "dm_constants_3rd.h"
#include "dm_error_type_3rd.h"
#include "dm_log_3rd.h"
#include "hichain_auth_connector_3rd.h"
#include "hichain_connector_callback_3rd.h"
#include "json_object.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace DistributedHardware {
namespace {
constexpr int64_t TEST_REQUEST_ID = 12345;
constexpr int64_t TEST_REQUEST_ID_SECOND = 67890;
constexpr int32_t TEST_OS_ACCOUNT_ID = 100;
constexpr uint32_t HICHAIN_DATA_SIZE = 10240;
constexpr uint32_t TEST_DATA_LEN = 8;
const std::string TEST_CRED_ID = "credIdTest";
}

class TestDeviceAuthCallback3rd final : public IDmDeviceAuthCallback3rd {
public:
    bool AuthDeviceTransmit(int64_t requestId, const uint8_t *data, uint32_t dataLen) override
    {
        ++transmitCount_;
        lastRequestId_ = requestId;
        lastDataLen_ = dataLen;
        return transmitResult_;
    }

    void AuthDeviceFinish(int64_t requestId) override
    {
        ++finishCount_;
    }

    void AuthDeviceError(int64_t requestId, int32_t errorCode) override
    {
        ++errorCount_;
        lastErrorCode_ = errorCode;
    }

    void AuthDeviceSessionKey(int64_t requestId, const uint8_t *sessionKey, uint32_t sessionKeyLen) override
    {
        ++sessionKeyCount_;
        lastSessionKeyLen_ = sessionKeyLen;
    }

    char *AuthDeviceRequest(int64_t requestId, int operationCode, const char *reqParams) override
    {
        ++requestCount_;
        lastOperationCode_ = operationCode;
        if (requestResult_.empty()) {
            return nullptr;
        }
        return strdup(requestResult_.c_str());
    }

    int GetTransmitCount() const
    {
        return transmitCount_;
    }

    int GetFinishCount() const
    {
        return finishCount_;
    }

    int GetErrorCount() const
    {
        return errorCount_;
    }

    int GetSessionKeyCount() const
    {
        return sessionKeyCount_;
    }

    int GetRequestCount() const
    {
        return requestCount_;
    }

    int32_t GetLastErrorCode() const
    {
        return lastErrorCode_;
    }

    uint32_t GetLastDataLen() const
    {
        return lastDataLen_;
    }

    uint32_t GetLastSessionKeyLen() const
    {
        return lastSessionKeyLen_;
    }

    int64_t GetLastRequestId() const
    {
        return lastRequestId_;
    }

    int GetLastOperationCode() const
    {
        return lastOperationCode_;
    }

    void SetTransmitResult(bool result)
    {
        transmitResult_ = result;
    }

    void SetRequestResult(const std::string &result)
    {
        requestResult_ = result;
    }

private:
    int transmitCount_ = 0;
    int finishCount_ = 0;
    int errorCount_ = 0;
    int sessionKeyCount_ = 0;
    int requestCount_ = 0;
    bool transmitResult_ = false;
    int32_t lastErrorCode_ = 0;
    uint32_t lastDataLen_ = 0;
    uint32_t lastSessionKeyLen_ = 0;
    int64_t lastRequestId_ = -1;
    int lastOperationCode_ = -1;
    std::string requestResult_;
};

class HiChainAuthConnector3rdTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();

    static std::shared_ptr<HiChainAuthConnector3rd> connector_;
    static std::shared_ptr<TestDeviceAuthCallback3rd> callback_;
};

void HiChainAuthConnector3rdTest::SetUpTestCase()
{
    LOGI("HiChainAuthConnector3rdTest::SetUpTestCase");
    // HC_SUCCESS(0). hichain must be initialized, otherwise GetCredAuthInstance() returns nullptr.
    ASSERT_EQ(0, InitDeviceAuthService());
}

void HiChainAuthConnector3rdTest::TearDownTestCase()
{
    LOGI("HiChainAuthConnector3rdTest::TearDownTestCase");
    DestroyDeviceAuthService();
}

void HiChainAuthConnector3rdTest::SetUp()
{
    LOGI("HiChainAuthConnector3rdTest::SetUp");
    connector_ = std::make_shared<HiChainAuthConnector3rd>();
    callback_ = std::make_shared<TestDeviceAuthCallback3rd>();
}

void HiChainAuthConnector3rdTest::TearDown()
{
    LOGI("HiChainAuthConnector3rdTest::TearDown");
    if (connector_ != nullptr) {
        connector_->UnRegisterHiChainAuthCallbackById(TEST_REQUEST_ID);
        connector_->UnRegisterHiChainAuthCallbackById(TEST_REQUEST_ID_SECOND);
    }
    connector_ = nullptr;
    callback_ = nullptr;
}

std::shared_ptr<HiChainAuthConnector3rd> HiChainAuthConnector3rdTest::connector_;
std::shared_ptr<TestDeviceAuthCallback3rd> HiChainAuthConnector3rdTest::callback_;

/**
 * @tc.name: RegisterHiChainAuthCallbackById_001
 * @tc.desc: Test register device auth callback with a new request id
 * @tc.type: FUNC
 */
HWTEST_F(HiChainAuthConnector3rdTest, RegisterHiChainAuthCallbackById_001, TestSize.Level1)
{
    int32_t ret = connector_->RegisterHiChainAuthCallbackById(TEST_REQUEST_ID, callback_);
    EXPECT_EQ(ret, DM_OK);
}

/**
 * @tc.name: RegisterHiChainAuthCallbackById_002
 * @tc.desc: Test register device auth callback with null callback
 * @tc.type: FUNC
 */
HWTEST_F(HiChainAuthConnector3rdTest, RegisterHiChainAuthCallbackById_002, TestSize.Level1)
{
    int32_t ret = connector_->RegisterHiChainAuthCallbackById(TEST_REQUEST_ID, nullptr);
    EXPECT_EQ(ret, DM_OK);
}

/**
 * @tc.name: RegisterHiChainAuthCallbackById_003
 * @tc.desc: Test register the same request id twice, the callback is overwritten
 * @tc.type: FUNC
 */
HWTEST_F(HiChainAuthConnector3rdTest, RegisterHiChainAuthCallbackById_003, TestSize.Level1)
{
    connector_->RegisterHiChainAuthCallbackById(TEST_REQUEST_ID, callback_);
    int32_t ret = connector_->RegisterHiChainAuthCallbackById(TEST_REQUEST_ID, nullptr);
    EXPECT_EQ(ret, DM_OK);
    uint8_t data[TEST_DATA_LEN] = { 0 };
    bool transmitRet = HiChainAuthConnector3rd::onTransmit(TEST_REQUEST_ID, data, TEST_DATA_LEN);
    EXPECT_FALSE(transmitRet);
}

/**
 * @tc.name: UnRegisterHiChainAuthCallbackById_001
 * @tc.desc: Test unregister a not registered request id
 * @tc.type: FUNC
 */
HWTEST_F(HiChainAuthConnector3rdTest, UnRegisterHiChainAuthCallbackById_001, TestSize.Level1)
{
    int32_t ret = connector_->UnRegisterHiChainAuthCallbackById(TEST_REQUEST_ID);
    EXPECT_EQ(ret, DM_OK);
}

/**
 * @tc.name: OnTransmit_001
 * @tc.desc: Test onTransmit without registered callback
 * @tc.type: FUNC
 */
HWTEST_F(HiChainAuthConnector3rdTest, OnTransmit_001, TestSize.Level1)
{
    uint8_t data[TEST_DATA_LEN] = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
    bool ret = HiChainAuthConnector3rd::onTransmit(TEST_REQUEST_ID, data, TEST_DATA_LEN);
    EXPECT_FALSE(ret);
}

/**
 * @tc.name: OnTransmit_002
 * @tc.desc: Test onTransmit with invalid data length which exceeds the limit
 * @tc.type: FUNC
 */
HWTEST_F(HiChainAuthConnector3rdTest, OnTransmit_002, TestSize.Level1)
{
    connector_->RegisterHiChainAuthCallbackById(TEST_REQUEST_ID, callback_);
    uint8_t data[TEST_DATA_LEN] = { 0 };
    bool ret = HiChainAuthConnector3rd::onTransmit(TEST_REQUEST_ID, data, HICHAIN_DATA_SIZE + 1);
    EXPECT_FALSE(ret);
    EXPECT_EQ(callback_->GetTransmitCount(), 0);
}

/**
 * @tc.name: OnTransmit_003
 * @tc.desc: Test onTransmit with null data
 * @tc.type: FUNC
 */
HWTEST_F(HiChainAuthConnector3rdTest, OnTransmit_003, TestSize.Level1)
{
    connector_->RegisterHiChainAuthCallbackById(TEST_REQUEST_ID, callback_);
    bool ret = HiChainAuthConnector3rd::onTransmit(TEST_REQUEST_ID, nullptr, TEST_DATA_LEN);
    EXPECT_FALSE(ret);
    EXPECT_EQ(callback_->GetTransmitCount(), 0);
}

/**
 * @tc.name: OnRequest_001
 * @tc.desc: Test onRequest without registered callback
 * @tc.type: FUNC
 */
HWTEST_F(HiChainAuthConnector3rdTest, OnRequest_001, TestSize.Level1)
{
    char *ret = HiChainAuthConnector3rd::onRequest(TEST_REQUEST_ID, 0, "reqParams");
    EXPECT_EQ(ret, nullptr);
}

/**
 * @tc.name: OnFinish_001
 * @tc.desc: Test onFinish without registered callback
 * @tc.type: FUNC
 */
HWTEST_F(HiChainAuthConnector3rdTest, OnFinish_001, TestSize.Level1)
{
    HiChainAuthConnector3rd::onFinish(TEST_REQUEST_ID, 0, "returnData");
    EXPECT_EQ(callback_->GetFinishCount(), 0);
}

/**
 * @tc.name: OnError_001
 * @tc.desc: Test onError without registered callback
 * @tc.type: FUNC
 */
HWTEST_F(HiChainAuthConnector3rdTest, OnError_001, TestSize.Level1)
{
    HiChainAuthConnector3rd::onError(TEST_REQUEST_ID, 0, 0, "errorReturn");
    EXPECT_EQ(callback_->GetErrorCount(), 0);
}

/**
 * @tc.name: OnSessionKeyReturned_001
 * @tc.desc: Test onSessionKeyReturned without registered callback
 * @tc.type: FUNC
 */
HWTEST_F(HiChainAuthConnector3rdTest, OnSessionKeyReturned_001, TestSize.Level1)
{
    uint8_t sessionKey[16] = { 0 };
    HiChainAuthConnector3rd::onSessionKeyReturned(TEST_REQUEST_ID, sessionKey, sizeof(sessionKey));
    EXPECT_EQ(callback_->GetSessionKeyCount(), 0);
}

/**
 * @tc.name: AuthCredentialPinCode_001
 * @tc.desc: Test AuthCredentialPinCode with empty pin code
 * @tc.type: FUNC
 */
HWTEST_F(HiChainAuthConnector3rdTest, AuthCredentialPinCode_001, TestSize.Level1)
{
    int32_t ret = connector_->AuthCredentialPinCode(TEST_OS_ACCOUNT_ID, TEST_REQUEST_ID, "");
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

/**
 * @tc.name: AuthCredentialPinCode_002
 * @tc.desc: Test AuthCredentialPinCode with a pin code shorter than the minimum size
 * @tc.type: FUNC
 */
HWTEST_F(HiChainAuthConnector3rdTest, AuthCredentialPinCode_002, TestSize.Level1)
{
    std::string shortPinCode(MIN_PINCODE_SIZE - 1, '1');
    int32_t ret = connector_->AuthCredentialPinCode(TEST_OS_ACCOUNT_ID, TEST_REQUEST_ID, shortPinCode);
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

/**
 * @tc.name: AuthCredential_001
 * @tc.desc: Test AuthCredential with empty credential id
 * @tc.type: FUNC
 */
HWTEST_F(HiChainAuthConnector3rdTest, AuthCredential_001, TestSize.Level1)
{
    int32_t ret = connector_->AuthCredential(TEST_OS_ACCOUNT_ID, TEST_REQUEST_ID, "", false);
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

/**
 * @tc.name: AuthCredential_002
 * @tc.desc: Test AuthCredential with a valid credential id
 * @tc.type: FUNC
 */
HWTEST_F(HiChainAuthConnector3rdTest, AuthCredential_002, TestSize.Level1)
{
    int32_t ret = connector_->AuthCredential(TEST_OS_ACCOUNT_ID, TEST_REQUEST_ID, TEST_CRED_ID, false);
    EXPECT_NE(ret, DM_OK);
}

/**
 * @tc.name: AuthCredential_003
 * @tc.desc: Test AuthCredential with a valid credential id and open cred auth
 * @tc.type: FUNC
 */
HWTEST_F(HiChainAuthConnector3rdTest, AuthCredential_003, TestSize.Level1)
{
    int32_t ret = connector_->AuthCredential(TEST_OS_ACCOUNT_ID, TEST_REQUEST_ID, TEST_CRED_ID, true);
    EXPECT_NE(ret, DM_OK);
}

/**
 * @tc.name: ProcessCredData_001
 * @tc.desc: Test ProcessCredData with empty data
 * @tc.type: FUNC
 */
HWTEST_F(HiChainAuthConnector3rdTest, ProcessCredData_001, TestSize.Level1)
{
    int32_t ret = connector_->ProcessCredData(TEST_REQUEST_ID, "");
    EXPECT_NE(ret, DM_OK);
}

/**
 * @tc.name: ProcessCredData_002
 * @tc.desc: Test ProcessCredData with invalid request id
 * @tc.type: FUNC
 */
HWTEST_F(HiChainAuthConnector3rdTest, ProcessCredData_002, TestSize.Level1)
{
    int32_t ret = connector_->ProcessCredData(TEST_REQUEST_ID, "credData");
    EXPECT_NE(ret, DM_OK);
}

/**
 * @tc.name: FreeJsonString_001
 * @tc.desc: Test FreeJsonString with a non null json string
 * @tc.type: FUNC
 */
HWTEST_F(HiChainAuthConnector3rdTest, FreeJsonString_001, TestSize.Level1)
{
    char *jsonStr = strdup("{\"credId\":\"test\"}");
    ASSERT_NE(jsonStr, nullptr);
    connector_->FreeJsonString(jsonStr);
}
} // namespace DistributedHardware
} // namespace OHOS

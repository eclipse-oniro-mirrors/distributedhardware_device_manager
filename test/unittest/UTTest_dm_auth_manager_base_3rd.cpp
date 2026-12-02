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

#include <gtest/gtest.h>
#include <map>
#include <memory>
#include <string>

#include "device_manager_data_struct_3rd.h"
#include "dm_auth_manager_base_3rd.h"
#include "dm_constants_3rd.h"
#include "dm_error_type_3rd.h"
#include "dm_log_3rd.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace DistributedHardware {
namespace {
constexpr int32_t TEST_SESSION_ID = 100;
constexpr uint64_t TEST_LOGICAL_SESSION_ID = 12345;
constexpr int32_t TEST_UID = 1000;
}

class TestAuthManagerBase3rd : public AuthManagerBase3rd {
public:
    bool GetIsCryptoSupport() override
    {
        return false;
    }

    bool AuthDeviceTransmit(int64_t requestId, const uint8_t *data, uint32_t dataLen) override
    {
        (void)requestId;
        (void)data;
        (void)dataLen;
        return false;
    }

    void AuthDeviceFinish(int64_t requestId) override
    {
        (void)requestId;
    }

    void AuthDeviceError(int64_t requestId, int32_t errorCode) override
    {
        (void)requestId;
        (void)errorCode;
    }

    void AuthDeviceSessionKey(int64_t requestId, const uint8_t *sessionKey, uint32_t sessionKeyLen) override
    {
        (void)requestId;
        (void)sessionKey;
        (void)sessionKeyLen;
    }

    char *AuthDeviceRequest(int64_t requestId, int operationCode, const char *reqParams) override
    {
        (void)requestId;
        (void)operationCode;
        (void)reqParams;
        return nullptr;
    }
};

class DmAuthManagerBase3rdTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();
};

void DmAuthManagerBase3rdTest::SetUpTestCase()
{
    LOGI("DmAuthManagerBase3rdTest::SetUpTestCase");
}

void DmAuthManagerBase3rdTest::TearDownTestCase()
{
    LOGI("DmAuthManagerBase3rdTest::TearDownTestCase");
}

void DmAuthManagerBase3rdTest::SetUp()
{
    LOGI("DmAuthManagerBase3rdTest::SetUp");
}

void DmAuthManagerBase3rdTest::TearDown()
{
    LOGI("DmAuthManagerBase3rdTest::TearDown");
}

/**
 * @tc.name: AuthDevice3rd_001
 * @tc.desc: Test AuthDevice3rd with empty parameters
 * @tc.type: FUNC
 */
HWTEST_F(DmAuthManagerBase3rdTest, AuthDevice3rd_001, TestSize.Level1)
{
    TestAuthManagerBase3rd manager;
    PeerTargetId3rd targetId;
    std::map<std::string, std::string> authParam;
    int32_t ret = manager.AuthDevice3rd(targetId, authParam, TEST_SESSION_ID, TEST_LOGICAL_SESSION_ID);
    EXPECT_EQ(ret, DM_OK);
}

/**
 * @tc.name: AuthPincode_001
 * @tc.desc: Test AuthPincode with empty parameters
 * @tc.type: FUNC
 */
HWTEST_F(DmAuthManagerBase3rdTest, AuthPincode_001, TestSize.Level1)
{
    TestAuthManagerBase3rd manager;
    PeerTargetId3rd targetId;
    std::map<std::string, std::string> authParam;
    int32_t ret = manager.AuthPincode(targetId, authParam, TEST_SESSION_ID, TEST_LOGICAL_SESSION_ID);
    EXPECT_EQ(ret, DM_OK);
}

/**
 * @tc.name: AuthCredential_001
 * @tc.desc: Test AuthCredential with empty parameters
 * @tc.type: FUNC
 */
HWTEST_F(DmAuthManagerBase3rdTest, AuthCredential_001, TestSize.Level1)
{
    TestAuthManagerBase3rd manager;
    PeerTargetId3rd targetId;
    std::map<std::string, std::string> authParam;
    int32_t ret = manager.AuthCredential(targetId, authParam, TEST_SESSION_ID, TEST_LOGICAL_SESSION_ID);
    EXPECT_EQ(ret, DM_OK);
}

/**
 * @tc.name: EstablishAuthChannel_001
 * @tc.desc: Test EstablishAuthChannel default implementation
 * @tc.type: FUNC
 */
HWTEST_F(DmAuthManagerBase3rdTest, EstablishAuthChannel_001, TestSize.Level1)
{
    TestAuthManagerBase3rd manager;
    int32_t ret = manager.EstablishAuthChannel(std::string("testDeviceId"));
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

/**
 * @tc.name: StartAuthProcess_001
 * @tc.desc: Test StartAuthProcess default implementation
 * @tc.type: FUNC
 */
HWTEST_F(DmAuthManagerBase3rdTest, StartAuthProcess_001, TestSize.Level1)
{
    TestAuthManagerBase3rd manager;
    int32_t ret = manager.StartAuthProcess(0);
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

/**
 * @tc.name: GetPinCode_001
 * @tc.desc: Test GetPinCode default implementation
 * @tc.type: FUNC
 */
HWTEST_F(DmAuthManagerBase3rdTest, GetPinCode_001, TestSize.Level1)
{
    TestAuthManagerBase3rd manager;
    std::string code;
    int32_t ret = manager.GetPinCode(code);
    EXPECT_EQ(ret, ERR_DM_FAILED);
    EXPECT_TRUE(code.empty());
}

/**
 * @tc.name: SetReasonAndFinish_001
 * @tc.desc: Test SetReasonAndFinish default implementation
 * @tc.type: FUNC
 */
HWTEST_F(DmAuthManagerBase3rdTest, SetReasonAndFinish_001, TestSize.Level1)
{
    TestAuthManagerBase3rd manager;
    int32_t ret = manager.SetReasonAndFinish(ERR_DM_FAILED, 0);
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

/**
 * @tc.name: ImportAuthCodeAndUid_001
 * @tc.desc: Test ImportAuthCodeAndUid default implementation
 * @tc.type: FUNC
 */
HWTEST_F(DmAuthManagerBase3rdTest, ImportAuthCodeAndUid_001, TestSize.Level1)
{
    TestAuthManagerBase3rd manager;
    int32_t ret = manager.ImportAuthCodeAndUid(std::string("com.test.pkg"), std::string("authCode"), TEST_UID);
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

} // namespace DistributedHardware
} // namespace OHOS

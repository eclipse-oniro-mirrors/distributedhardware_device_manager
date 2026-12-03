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
#include <string>
#include <vector>

#include "device_manager_data_struct_3rd.h"
#include "deviceprofile_connector_3rd.h"
#include "dm_constants_3rd.h"
#include "dm_error_type_3rd.h"
#include "dm_log_3rd.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace DistributedHardware {
namespace {
constexpr int32_t TEST_USER_ID = 100;
constexpr size_t INVALID_SESSION_KEY_LENGTH = 513;
}

class DeviceProfileConnector3rdTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();

    static DeviceProfileConnector3rd *connector_;
};

void DeviceProfileConnector3rdTest::SetUpTestCase()
{
    LOGI("DeviceProfileConnector3rdTest::SetUpTestCase");
}

void DeviceProfileConnector3rdTest::TearDownTestCase()
{
    LOGI("DeviceProfileConnector3rdTest::TearDownTestCase");
}

void DeviceProfileConnector3rdTest::SetUp()
{
    connector_ = &DeviceProfileConnector3rd::GetInstance();
    ASSERT_NE(connector_, nullptr);
}

void DeviceProfileConnector3rdTest::TearDown()
{
    connector_ = nullptr;
}

DeviceProfileConnector3rd *DeviceProfileConnector3rdTest::connector_;

/**
 * @tc.name: GetInstance_001
 * @tc.desc: Test GetInstance returns the same singleton instance
 * @tc.type: FUNC
 */
HWTEST_F(DeviceProfileConnector3rdTest, GetInstance_001, TestSize.Level1)
{
    DeviceProfileConnector3rd *firstInstance = &DeviceProfileConnector3rd::GetInstance();
    DeviceProfileConnector3rd *secondInstance = &DeviceProfileConnector3rd::GetInstance();
    EXPECT_EQ(firstInstance, secondInstance);
    EXPECT_EQ(firstInstance, connector_);
}

/**
 * @tc.name: CreateDpConnectorInstance_001
 * @tc.desc: Test CreateDpConnectorInstance returns the singleton instance
 * @tc.type: FUNC
 */
HWTEST_F(DeviceProfileConnector3rdTest, CreateDpConnectorInstance_001, TestSize.Level1)
{
    IDeviceProfileConnector *connector = CreateDpConnectorInstance();
    ASSERT_NE(connector, nullptr);
    EXPECT_EQ(connector, static_cast<IDeviceProfileConnector *>(connector_));
}

/**
 * @tc.name: CreateDpConnectorInstance_002
 * @tc.desc: Test CreateDpConnectorInstance returns the same instance twice
 * @tc.type: FUNC
 */
HWTEST_F(DeviceProfileConnector3rdTest, CreateDpConnectorInstance_002, TestSize.Level1)
{
    IDeviceProfileConnector *firstConnector = CreateDpConnectorInstance();
    IDeviceProfileConnector *secondConnector = CreateDpConnectorInstance();
    EXPECT_EQ(firstConnector, secondConnector);
}

/**
 * @tc.name: PutSessionKey_001
 * @tc.desc: Test PutSessionKey with an empty session key array
 * @tc.type: FUNC
 */
HWTEST_F(DeviceProfileConnector3rdTest, PutSessionKey_001, TestSize.Level1)
{
    std::vector<unsigned char> sessionKeyArray;
    int32_t sessionKeyId = 0;
    int32_t ret = connector_->PutSessionKey(TEST_USER_ID, sessionKeyArray, sessionKeyId);
    EXPECT_EQ(ret, ERR_DM_FAILED);
    EXPECT_EQ(sessionKeyId, 0);
}

/**
 * @tc.name: PutSessionKey_002
 * @tc.desc: Test PutSessionKey with a session key array which exceeds the maximum length
 * @tc.type: FUNC
 */
HWTEST_F(DeviceProfileConnector3rdTest, PutSessionKey_002, TestSize.Level1)
{
    std::vector<unsigned char> sessionKeyArray(INVALID_SESSION_KEY_LENGTH, 0x01);
    int32_t sessionKeyId = 0;
    int32_t ret = connector_->PutSessionKey(TEST_USER_ID, sessionKeyArray, sessionKeyId);
    EXPECT_EQ(ret, ERR_DM_FAILED);
    EXPECT_EQ(sessionKeyId, 0);
}

} // namespace DistributedHardware
} // namespace OHOS

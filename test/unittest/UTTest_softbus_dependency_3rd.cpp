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
#include <memory>
#include <string>

#include "device_manager_data_struct_3rd.h"
#include "dm_constants_3rd.h"
#include "dm_error_type_3rd.h"
#include "dm_log_3rd.h"
#include "softbus_connector_3rd.h"
#include "softbus_session_3rd.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace DistributedHardware {
namespace {
constexpr int32_t TEST_SESSION_ID = 100;
constexpr size_t MAX_DATA_LEN = 4096000;
}

class SoftbusDependency3rdTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();

    static std::shared_ptr<SoftbusConnector3rd> connector_;
    static std::shared_ptr<SoftbusSession3rd> session_;
};

void SoftbusDependency3rdTest::SetUpTestCase()
{
    LOGI("SoftbusDependency3rdTest::SetUpTestCase");
}

void SoftbusDependency3rdTest::TearDownTestCase()
{
    LOGI("SoftbusDependency3rdTest::TearDownTestCase");
}

void SoftbusDependency3rdTest::SetUp()
{
    connector_ = std::make_shared<SoftbusConnector3rd>();
    session_ = std::make_shared<SoftbusSession3rd>();
}

void SoftbusDependency3rdTest::TearDown()
{
    connector_ = nullptr;
    session_ = nullptr;
}

std::shared_ptr<SoftbusConnector3rd> SoftbusDependency3rdTest::connector_;
std::shared_ptr<SoftbusSession3rd> SoftbusDependency3rdTest::session_;

/**
 * @tc.name: SoftbusConnector3rd_001
 * @tc.desc: Test SoftbusConnector3rd construction and destruction
 * @tc.type: FUNC
 */
HWTEST_F(SoftbusDependency3rdTest, SoftbusConnector3rd_001, TestSize.Level1)
{
    ASSERT_NE(connector_, nullptr);
    std::shared_ptr<SoftbusSession3rd> session = connector_->GetSoftbusSession();
    EXPECT_NE(session, nullptr);
}

/**
 * @tc.name: SoftbusConnector3rd_002
 * @tc.desc: Test GetSoftbusSession returns the same instance
 * @tc.type: FUNC
 */
HWTEST_F(SoftbusDependency3rdTest, SoftbusConnector3rd_002, TestSize.Level1)
{
    std::shared_ptr<SoftbusSession3rd> firstSession = connector_->GetSoftbusSession();
    std::shared_ptr<SoftbusSession3rd> secondSession = connector_->GetSoftbusSession();
    EXPECT_EQ(firstSession, secondSession);
}

/**
 * @tc.name: SendData_001
 * @tc.desc: Test SendData with a message which exceeds the maximum data length
 * @tc.type: FUNC
 */
HWTEST_F(SoftbusDependency3rdTest, SendData_001, TestSize.Level1)
{
    std::string message(MAX_DATA_LEN + 1, 'a');
    int32_t ret = session_->SendData(TEST_SESSION_ID, message);
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

} // namespace DistributedHardware
} // namespace OHOS

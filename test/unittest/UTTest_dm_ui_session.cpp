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

#include "ability_connect_callback_stub.h"
#include "ability_manager_ipc_interface_code.h"
#include "dm_system_ability_manager_mock.h"
#include "dm_ui_api.h"
#include "ipc_object_stub.h"
#include "iservice_registry.h"
#include "system_ability_definition.h"

namespace OHOS {
namespace {
sptr<ISystemAbilityManager> g_sessionSam;
}

sptr<ISystemAbilityManager> SystemAbilityManagerClient::GetSystemAbilityManager()
{
    return g_sessionSam;
}
} // namespace OHOS

namespace OHOS::DistributedHardware {
namespace {
using testing::NiceMock;
using testing::Return;
using testing::ext::TestSize;

constexpr int32_t UI_ERROR = -1;
constexpr int32_t TEST_USER = 101;
class Connection final : public AAFwk::AbilityConnectionStub {
public:
    void OnAbilityConnectDone(const AppExecFwk::ElementName &, const sptr<IRemoteObject> &, int) override
    {
    }
    void OnAbilityDisconnectDone(const AppExecFwk::ElementName &, int) override
    {
    }
};

class AbilityRemote final : public IPCObjectStub {
public:
    bool IsProxyObject() const override
    {
        return true;
    }

    int SendRequest(uint32_t code, MessageParcel &, MessageParcel &reply, MessageOption &) override
    {
        int32_t result = ERR_OK;
        if (code == static_cast<uint32_t>(AAFwk::AbilityManagerInterfaceCode::CONNECT_ABILITY_WITH_TYPE)) {
            ++connects;
            if (failFirstConnect && connects == 1) {
                result = UI_ERROR;
            }
        } else if (code == static_cast<uint32_t>(AAFwk::AbilityManagerInterfaceCode::DISCONNECT_ABILITY)) {
            ++disconnects;
            result = disconnectResult;
        } else {
            ADD_FAILURE() << "Unexpected AbilityManager command";
            return UI_ERROR;
        }
        return reply.WriteInt32(result) ? ERR_OK : UI_ERROR;
    }

    int connects = 0;
    int disconnects = 0;
    bool failFirstConnect = false;
    int32_t disconnectResult = ERR_OK;
};

class DmUiSession : public testing::Test {
public:
    void SetUp() override
    {
        api_ = DmGetUiApi();
        ASSERT_NE(api_, nullptr);
        ASSERT_NE(api_->connect, nullptr);
        ASSERT_NE(api_->disconnect, nullptr);
        sam_ = new NiceMock<SystemAbilityManagerMock>;
        ability_ = new AbilityRemote;
        connection_ = new Connection;
        ASSERT_NE(sam_, nullptr);
        ASSERT_NE(ability_, nullptr);
        ASSERT_NE(connection_, nullptr);
        g_sessionSam = sam_;
        EXPECT_CALL(*sam_, GetSystemAbility(ABILITY_MGR_SERVICE_ID)).WillRepeatedly(Return(ability_));
    }

    void TearDown() override
    {
        g_sessionSam = nullptr;
    }

protected:
    const DmUiApi *api_ = nullptr;
    sptr<NiceMock<SystemAbilityManagerMock>> sam_;
    sptr<AbilityRemote> ability_;
    sptr<AAFwk::IAbilityConnection> connection_;
};
} // namespace

HWTEST_F(DmUiSession, InvalidArgumentsRejected001, TestSize.Level1)
{
    EXPECT_EQ(api_->connect(nullptr, TEST_USER), UI_ERROR);
    EXPECT_EQ(api_->disconnect(nullptr), UI_ERROR);
    const sptr<AAFwk::IAbilityConnection> emptyConnection;
    EXPECT_EQ(api_->connect(&emptyConnection, TEST_USER), UI_ERROR);
    EXPECT_EQ(api_->disconnect(&emptyConnection), UI_ERROR);
}

HWTEST_F(DmUiSession, ConnectFallsBackAndDisconnectUsesSameCallback001, TestSize.Level1)
{
    ability_->failFirstConnect = true;
    EXPECT_EQ(api_->connect(&connection_, TEST_USER), ERR_OK);
    EXPECT_EQ(ability_->connects, 2);
    ability_->disconnectResult = UI_ERROR;
    EXPECT_EQ(api_->disconnect(&connection_), UI_ERROR);
    ability_->disconnectResult = ERR_OK;
    EXPECT_EQ(api_->disconnect(&connection_), ERR_OK);
    EXPECT_EQ(ability_->disconnects, 2);
}

HWTEST_F(DmUiSession, MissingAbilityManagerRejectsConnect001, TestSize.Level1)
{
    g_sessionSam = nullptr;
    EXPECT_EQ(api_->connect(&connection_, TEST_USER), UI_ERROR);
    EXPECT_EQ(api_->disconnect(&connection_), UI_ERROR);
    EXPECT_EQ(ability_->connects, 0);
}
} // namespace OHOS::DistributedHardware

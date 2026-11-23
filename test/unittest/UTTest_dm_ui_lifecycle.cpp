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

#include <atomic>
#include <chrono>
#include <cstring>
#include <mutex>
#include <thread>
#include <vector>

#include <gtest/gtest.h>

#include "ability_connect_callback_interface.h"
#include "dm_dialog_manager.h"
#include "dm_ui_api.h"
#include "ipc_object_stub.h"
#include "string_ex.h"

namespace OHOS::DistributedHardware {
namespace {
using testing::ext::TestSize;
using namespace std::chrono_literals;

constexpr int32_t UI_ERROR = -1;
constexpr int32_t TARGET_TERMINATED = -1;
constexpr uint32_t SHOW_DIALOG = 1;
constexpr uint32_t CLOSE_DIALOG = 3;
constexpr int32_t PARCEL_PAIRS = 3;
constexpr char UI_SO[] = "libdm_ui.z.so";
constexpr char EMPTY_PARAMS[] = "{}";
constexpr char PIN_PARAMS[] = "123456";
constexpr char INPUT_PARAMS[] = "peer";

std::atomic<int> g_attempts{0};
std::atomic<int> g_opens{0};
std::atomic<int> g_closes{0};
std::atomic<int> g_connectCalls{0};
std::atomic<int> g_disconnectCalls{0};
std::atomic<bool> g_failLoad{false};
std::atomic<bool> g_missingSymbol{false};
std::atomic<bool> g_badVersion{false};
std::atomic<bool> g_failConnect{false};
std::atomic<bool> g_failDisconnect{false};
std::mutex g_connectionsMutex;
std::vector<sptr<AAFwk::IAbilityConnection>> g_connections;

int32_t Prepare(DmDialogType, const char *data, size_t size, int32_t *, WriteUiPayload write, void *output)
{
    if (write == nullptr || data == nullptr || output == nullptr) {
        return UI_ERROR;
    }
    write(output, data, size);
    return ERR_OK;
}

int32_t Connect(void *value, int32_t)
{
    const bool fail = g_failConnect || value == nullptr;
    ++g_connectCalls;
    if (fail) {
        return UI_ERROR;
    }
    std::lock_guard lock(g_connectionsMutex);
    g_connections.emplace_back(static_cast<AAFwk::IAbilityConnection *>(value));
    return ERR_OK;
}

int32_t Disconnect(void *value)
{
    ++g_disconnectCalls;
    return value != nullptr && !g_failDisconnect ? ERR_OK : UI_ERROR;
}

const DmUiApi *GetTestApi()
{
    static const DmUiApi api{DM_UI_API_VERSION, Prepare, Connect, Disconnect};
    static const DmUiApi wrongVersion{DM_UI_API_VERSION + 1, Prepare, Connect, Disconnect};
    return g_badVersion ? &wrongVersion : &api;
}

template <typename Condition> bool WaitUntil(Condition condition, std::chrono::milliseconds timeout = 2500ms)
{
    const auto end = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < end && !condition()) {
        std::this_thread::sleep_for(5ms);
    }
    return condition();
}

size_t ConnectionCount()
{
    std::lock_guard lock(g_connectionsMutex);
    return g_connections.size();
}

sptr<AAFwk::IAbilityConnection> GetConnection(size_t index)
{
    std::lock_guard lock(g_connectionsMutex);
    return index < g_connections.size() ? g_connections[index] : nullptr;
}

class DialogRemote final : public IPCObjectStub {
public:
    int SendRequest(uint32_t code, MessageParcel &data, MessageParcel &, MessageOption &) override
    {
        if (code == CLOSE_DIALOG) {
            ++closes;
            return ERR_OK;
        }
        if (code != SHOW_DIALOG) {
            ADD_FAILURE() << "Unexpected dialog command";
            return UI_ERROR;
        }
        EXPECT_EQ(data.ReadInt32(), PARCEL_PAIRS);
        EXPECT_EQ(data.ReadString16(), u"bundleName");
        EXPECT_EQ(data.ReadString16(), u"com.ohos.devicemanagerui");
        EXPECT_EQ(data.ReadString16(), u"abilityName");
        auto ability = Str16ToStr8(data.ReadString16());
        EXPECT_EQ(data.ReadString16(), u"parameters");
        EXPECT_FALSE(data.ReadString16().empty());
        {
            std::lock_guard lock(mutex_);
            ability_ = std::move(ability);
        }
        ++shows;
        return ERR_OK;
    }

    std::string AbilityName()
    {
        std::lock_guard lock(mutex_);
        return ability_;
    }

    std::atomic<int> shows{0};
    std::atomic<int> closes{0};

private:
    std::mutex mutex_;
    std::string ability_;
};

class DmUiLifecycle : public testing::Test {
public:
    void SetUp() override
    {
        g_attempts = 0;
        g_opens = 0;
        g_closes = 0;
        g_connectCalls = 0;
        g_disconnectCalls = 0;
        g_failLoad = false;
        g_missingSymbol = false;
        g_badVersion = false;
        g_failConnect = false;
        g_failDisconnect = false;
        peer_ = new DialogRemote;
        ASSERT_NE(peer_, nullptr);
    }

    void TearDown() override
    {
        EXPECT_TRUE(WaitUntil([] { return g_opens == g_closes; }));
        std::lock_guard lock(g_connectionsMutex);
        g_connections.clear();
    }

protected:
    void EmitConnected(size_t index)
    {
        auto connection = GetConnection(index);
        ASSERT_NE(connection, nullptr);
        connection->OnAbilityConnectDone(AppExecFwk::ElementName(), peer_, ERR_OK);
    }

    void ExpectDisplay(int count, const char *suffix)
    {
        ASSERT_TRUE(WaitUntil([&] { return peer_->shows == count; }));
        EXPECT_NE(peer_->AbilityName().find(suffix), std::string::npos);
    }

    sptr<DialogRemote> peer_;
};
} // namespace

extern "C" void *WrapDlopen(const char *name, int)
{
    if (name == nullptr || std::strcmp(name, UI_SO) != 0) {
        ADD_FAILURE() << "Unexpected module name";
        return nullptr;
    }
    const bool fail = g_failLoad;
    ++g_attempts;
    if (fail) {
        return nullptr;
    }
    ++g_opens;
    return &g_opens;
}

extern "C" void *WrapDlsym(void *handle, const char *name)
{
    EXPECT_EQ(handle, &g_opens);
    EXPECT_STREQ(name, DM_UI_API_SYMBOL);
    return g_missingSymbol ? nullptr : reinterpret_cast<void *>(GetTestApi);
}

extern "C" void *WrapDlsymTime64(void *handle, const char *name)
{
    return WrapDlsym(handle, name);
}

extern "C" int WrapDlclose(void *handle)
{
    EXPECT_EQ(handle, &g_opens);
    ++g_closes;
    return ERR_OK;
}

HWTEST_F(DmUiLifecycle, BindingWithoutDialogKeepsModuleUnloaded001, TestSize.Level1)
{
    DmDialogManager binding;
    binding.CloseDialog(DmDialogType::CONFIRM);
    binding.Finish();
    EXPECT_EQ(g_attempts, 0);
}

HWTEST_F(DmUiLifecycle, FourDialogsShareOneConnectionAndModule001, TestSize.Level1)
{
    DmDialogManager binding;
    binding.ShowConfirmDialog(EMPTY_PARAMS);
    ASSERT_TRUE(WaitUntil([] { return ConnectionCount() == 1; }));
    EmitConnected(0);
    ExpectDisplay(1, "ConfirmUIExtAbility");

    binding.CloseDialog(DmDialogType::CONFIRM);
    ASSERT_TRUE(WaitUntil([&] { return peer_->closes == 1; }));
    EXPECT_EQ(g_closes, 0);
    binding.ShowPinDialog(PIN_PARAMS);
    ExpectDisplay(2, "PincodeUIExtAbility");
    binding.CloseDialog(DmDialogType::CONFIRM);
    binding.ShowPinDialog(PIN_PARAMS);
    ExpectDisplay(3, "PincodeUIExtAbility");
    EXPECT_EQ(peer_->closes, 1);

    binding.ShowInputDialog(INPUT_PARAMS);
    ExpectDisplay(4, "InputUIExtAbility");
    binding.ShowServiceBindConfirmDialog(EMPTY_PARAMS);
    ExpectDisplay(5, "ConfirmUIExtAbility");
    binding.Finish();
    ASSERT_TRUE(WaitUntil([] { return g_closes == 1; }));
    EXPECT_EQ(g_opens, 1);
    EXPECT_EQ(g_disconnectCalls, 1);
    EXPECT_EQ(ConnectionCount(), 1);
}

HWTEST_F(DmUiLifecycle, CancelWhileConnectingSuppressesLateShow001, TestSize.Level1)
{
    DmDialogManager binding;
    binding.ShowPinDialog(PIN_PARAMS);
    ASSERT_TRUE(WaitUntil([] { return ConnectionCount() == 1; }));
    binding.Finish();
    EmitConnected(0);
    ASSERT_TRUE(WaitUntil([] { return g_closes == 1; }));
    EXPECT_EQ(peer_->shows, 0);
    EXPECT_EQ(g_disconnectCalls, 1);
}

HWTEST_F(DmUiLifecycle, StaleConnectionCannotReplaceNewBinding001, TestSize.Level1)
{
    DmDialogManager previous;
    previous.ShowPinDialog(PIN_PARAMS);
    ASSERT_TRUE(WaitUntil([] { return ConnectionCount() == 1; }));
    DmDialogManager next;
    next.ShowInputDialog(INPUT_PARAMS);
    ASSERT_TRUE(WaitUntil([] { return ConnectionCount() == 2; }));
    previous.Finish();
    EmitConnected(0);
    EmitConnected(1);
    ExpectDisplay(1, "InputUIExtAbility");
    EXPECT_EQ(g_closes, 0);
    next.Finish();
    ASSERT_TRUE(WaitUntil([] { return g_closes == 1; }));
    EXPECT_EQ(g_opens, 1);
    EXPECT_EQ(g_disconnectCalls, 2);
}

HWTEST_F(DmUiLifecycle, FailedFirstLoadCanRetry001, TestSize.Level1)
{
    DmDialogManager binding;
    g_failLoad = true;
    binding.ShowConfirmDialog(EMPTY_PARAMS);
    ASSERT_TRUE(WaitUntil([] { return g_attempts == 1; }));
    binding.Finish();
    DmDialogManager retry;
    g_failLoad = false;
    retry.ShowInputDialog(INPUT_PARAMS);
    ASSERT_TRUE(WaitUntil([] { return ConnectionCount() == 1; }));
    retry.Finish();
    EmitConnected(0);
    ASSERT_TRUE(WaitUntil([] { return g_closes == 1; }));
    EXPECT_EQ(g_opens, 1);
}

HWTEST_F(DmUiLifecycle, IncompatibleApiIsClosedAndCanRetry001, TestSize.Level1)
{
    DmDialogManager binding;
    g_missingSymbol = true;
    binding.ShowConfirmDialog(EMPTY_PARAMS);
    ASSERT_TRUE(WaitUntil([] { return g_closes == 1; }));
    g_missingSymbol = false;
    g_badVersion = true;
    binding.ShowConfirmDialog(EMPTY_PARAMS);
    ASSERT_TRUE(WaitUntil([] { return g_closes == 2; }));
    g_badVersion = false;
    binding.ShowInputDialog(INPUT_PARAMS);
    ASSERT_TRUE(WaitUntil([] { return ConnectionCount() == 1; }));
    binding.Finish();
    EmitConnected(0);
    ASSERT_TRUE(WaitUntil([] { return g_closes == 3; }));
}

HWTEST_F(DmUiLifecycle, TargetTerminationAllowsNextConnection001, TestSize.Level1)
{
    DmDialogManager binding;
    binding.ShowPinDialog(PIN_PARAMS);
    ASSERT_TRUE(WaitUntil([] { return ConnectionCount() == 1; }));
    EmitConnected(0);
    ExpectDisplay(1, "PincodeUIExtAbility");
    auto connection = GetConnection(0);
    ASSERT_NE(connection, nullptr);
    connection->OnAbilityDisconnectDone(AppExecFwk::ElementName(), TARGET_TERMINATED);
    binding.ShowInputDialog(INPUT_PARAMS);
    ASSERT_TRUE(WaitUntil([] { return ConnectionCount() == 2; }));
    EmitConnected(1);
    ExpectDisplay(2, "InputUIExtAbility");
    binding.Finish();
    ASSERT_TRUE(WaitUntil([] { return g_closes == 1; }));
    EXPECT_EQ(g_opens, 1);
}

HWTEST_F(DmUiLifecycle, FailedConnectAllowsRetryAndFailedDisconnectReleases001, TestSize.Level1)
{
    DmDialogManager binding;
    g_failConnect = true;
    binding.ShowPinDialog(PIN_PARAMS);
    ASSERT_TRUE(WaitUntil([] { return g_connectCalls == 1; }));
    g_failConnect = false;
    binding.ShowInputDialog(INPUT_PARAMS);
    ASSERT_TRUE(WaitUntil([] { return ConnectionCount() == 1; }));
    EmitConnected(0);
    ExpectDisplay(1, "InputUIExtAbility");
    g_failDisconnect = true;
    binding.Finish();
    ASSERT_TRUE(WaitUntil([] { return g_closes == 1; }));
    EXPECT_EQ(g_disconnectCalls, 1);
}
} // namespace OHOS::DistributedHardware

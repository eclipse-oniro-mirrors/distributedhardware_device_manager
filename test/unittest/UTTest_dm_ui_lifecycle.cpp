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
#include "ffrt.h"
#include "ipc_object_stub.h"
#include "json_object.h"
#include "string_ex.h"

namespace OHOS::DistributedHardware {
namespace {
using testing::ext::TestSize;
using namespace std::chrono_literals;

constexpr int32_t UI_ERROR = -1;
constexpr int32_t TARGET_TERMINATED = -1;
constexpr int32_t DEFAULT_USER_ID = -1;
constexpr int32_t DEFAULT_DEVICE_TYPE = -1;
constexpr int32_t SERVICE_USER_ID = 101;
constexpr uint32_t SHOW_DIALOG = 1;
constexpr uint32_t CLOSE_DIALOG = 3;
constexpr int32_t PARCEL_PAIRS = 3;
constexpr char UI_SO[] = "libdm_ui.z.so";
constexpr char EMPTY_PARAMS[] = "{}";
constexpr char PIN_PARAMS[] = "123456";
constexpr char INPUT_PARAMS[] = "peer";
constexpr int32_t DEVICE_TYPE = 14;
constexpr int32_t UPPER_WINDOW_LEVEL = 2;
constexpr char CONFIRM_PARAMS[] =
    R"({"REQUESTER":"peer","LOCALDEVICETYPE":14,"APPOPERATION":"read","hostPkgLabel":"Example",)"
    R"("isProxyBind":true,"appUserData":"app","title":"confirmation"})";
constexpr char SERVICE_PARAMS[] =
    R"({"REQUESTER":"peer","userId":101,"isServiceBind":true,"serviceUserData":"service",)"
    R"("isProxyBind":true,"title":"service confirmation"})";

std::atomic<int> g_attempts{0};
std::atomic<int> g_opens{0};
std::atomic<int> g_closes{0};
std::atomic<int> g_connectCalls{0};
std::atomic<int> g_disconnectCalls{0};
std::atomic<int32_t> g_connectUserId{DEFAULT_USER_ID};
std::atomic<bool> g_failLoad{false};
std::atomic<bool> g_missingSymbol{false};
std::atomic<bool> g_missingDisconnect{false};
std::atomic<bool> g_failConnect{false};
std::atomic<bool> g_failDisconnect{false};
std::atomic<bool> g_holdDisconnect{false};
std::atomic<bool> g_reportDisconnect{false};
std::mutex g_connectionsMutex;
std::vector<sptr<AAFwk::IAbilityConnection>> g_connections;
std::thread::id g_connectThread;

int32_t Connect(const void *value, int32_t userId)
{
    ++g_connectCalls;
    if (g_failConnect || value == nullptr) {
        return UI_ERROR;
    }
    const auto &callback = *static_cast<const sptr<AAFwk::IAbilityConnection> *>(value);
    if (callback == nullptr) {
        return UI_ERROR;
    }
    std::lock_guard lock(g_connectionsMutex);
    g_connections.push_back(callback);
    g_connectUserId = userId;
    g_connectThread = std::this_thread::get_id();
    return ERR_OK;
}

int32_t Disconnect(const void *value)
{
    ++g_disconnectCalls;
    while (g_holdDisconnect) {
        std::this_thread::sleep_for(1ms);
    }
    if (g_failDisconnect || value == nullptr) {
        return UI_ERROR;
    }
    const auto &callback = *static_cast<const sptr<AAFwk::IAbilityConnection> *>(value);
    if (callback == nullptr) {
        return UI_ERROR;
    }
    if (g_reportDisconnect) {
        callback->OnAbilityDisconnectDone(AppExecFwk::ElementName(), ERR_OK);
    }
    return ERR_OK;
}

const DmUiApi *GetTestApi()
{
    static const DmUiApi api{Connect, Disconnect};
    static const DmUiApi incompleteApi{Connect, nullptr};
    return g_missingDisconnect ? &incompleteApi : &api;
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

std::thread::id GetConnectThread()
{
    std::lock_guard lock(g_connectionsMutex);
    return g_connectThread;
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
            std::lock_guard lock(mutex_);
            closeThread_ = std::this_thread::get_id();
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
        {
            std::lock_guard lock(mutex_);
            ability_ = std::move(ability);
            payload_ = Str16ToStr8(data.ReadString16());
            EXPECT_FALSE(payload_.empty());
        }
        ++shows;
        return ERR_OK;
    }

    std::string AbilityName()
    {
        std::lock_guard lock(mutex_);
        return ability_;
    }

    std::thread::id CloseThread()
    {
        std::lock_guard lock(mutex_);
        return closeThread_;
    }

    std::string Payload()
    {
        std::lock_guard lock(mutex_);
        return payload_;
    }

    std::atomic<int> shows{0};
    std::atomic<int> closes{0};

private:
    std::mutex mutex_;
    std::string ability_;
    std::string payload_;
    std::thread::id closeThread_;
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
        g_connectUserId = DEFAULT_USER_ID;
        g_failLoad = false;
        g_missingSymbol = false;
        g_missingDisconnect = false;
        g_failConnect = false;
        g_failDisconnect = false;
        g_holdDisconnect = false;
        g_reportDisconnect = false;
        peer_ = new DialogRemote;
        ASSERT_NE(peer_, nullptr);
    }

    void TearDown() override
    {
        dialogs_.Finish();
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

    DmDialogManager &dialogs_ = DmDialogManager::GetInstance();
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
    dialogs_.CloseDialog();
    dialogs_.Finish();
    EXPECT_EQ(g_attempts, 0);
}

HWTEST_F(DmUiLifecycle, FourDialogsReuseConnectionAndModule001, TestSize.Level1)
{
    dialogs_.ShowConfirmDialog(CONFIRM_PARAMS);
    ASSERT_TRUE(WaitUntil([] { return ConnectionCount() == 1; }));
    EmitConnected(0);
    ExpectDisplay(1, "ConfirmUIExtAbility");
    JsonObject confirmation(peer_->Payload());
    EXPECT_EQ(confirmation["deviceName"].Get<std::string>(), INPUT_PARAMS);
    EXPECT_EQ(confirmation["deviceType"].Get<int32_t>(), DEVICE_TYPE);
    EXPECT_EQ(confirmation["hostPkgLabel"].Get<std::string>(), "Example");
    EXPECT_EQ(confirmation["appOperationStr"].Get<std::string>(), "read");
    EXPECT_EQ(confirmation["appUserData"].Get<std::string>(), "app");
    EXPECT_EQ(confirmation["title"].Get<std::string>(), "confirmation");
    EXPECT_TRUE(confirmation["isProxyBind"].Get<bool>());
    EXPECT_FALSE(confirmation.Contains("serviceType"));

    dialogs_.CloseDialog();
    ASSERT_TRUE(WaitUntil([&] { return peer_->closes == 1; }));
    EXPECT_EQ(g_closes, 0);
    dialogs_.ShowPinDialog(PIN_PARAMS);
    ExpectDisplay(2, "PincodeUIExtAbility");
    EXPECT_EQ(peer_->closes, 1);

    dialogs_.ShowInputDialog(INPUT_PARAMS);
    ExpectDisplay(3, "InputUIExtAbility");
    dialogs_.ShowServiceBindConfirmDialog(EMPTY_PARAMS);
    ExpectDisplay(4, "ConfirmUIExtAbility");
    dialogs_.Finish();
    ASSERT_TRUE(WaitUntil([] { return g_closes == 1; }));
    EXPECT_EQ(g_opens, 1);
    EXPECT_EQ(g_disconnectCalls, 1);
    EXPECT_EQ(ConnectionCount(), 1);
    EXPECT_EQ(peer_->closes, 2);
}

HWTEST_F(DmUiLifecycle, DialogPayloadKeepsUserUntilFinish001, TestSize.Level1)
{
    dialogs_.ShowServiceBindConfirmDialog(SERVICE_PARAMS);
    ASSERT_EQ(ConnectionCount(), 1);
    EXPECT_EQ(g_connectUserId, SERVICE_USER_ID);
    EmitConnected(0);
    ExpectDisplay(1, "ConfirmUIExtAbility");
    EXPECT_EQ(JsonObject(peer_->Payload())["serviceUserData"].Get<std::string>(), "service");

    dialogs_.CloseDialog();
    dialogs_.ShowPinDialogWithUserId(PIN_PARAMS, SERVICE_USER_ID);
    ExpectDisplay(2, "PincodeUIExtAbility");
    JsonObject pin(peer_->Payload());
    EXPECT_EQ(pin["pinCode"].Get<std::string>(), PIN_PARAMS);
    EXPECT_EQ(pin["serviceUserData"].Get<std::string>(), "");
    EXPECT_EQ(ConnectionCount(), 1);
    dialogs_.Finish();

    dialogs_.ShowConfirmDialog(EMPTY_PARAMS);
    ASSERT_EQ(ConnectionCount(), 2);
    EXPECT_EQ(g_connectUserId, DEFAULT_USER_ID);
    EmitConnected(1);
    ExpectDisplay(3, "ConfirmUIExtAbility");
    JsonObject confirmation(peer_->Payload());
    EXPECT_FALSE(confirmation["isServiceBind"].Get<bool>());
    EXPECT_FALSE(confirmation["isProxyBind"].Get<bool>());
    EXPECT_EQ(confirmation["serviceUserData"].Get<std::string>(), "");
    EXPECT_EQ(confirmation["title"].Get<std::string>(), "");
}

HWTEST_F(DmUiLifecycle, PendingConnectionKeepsBaseDialogFields001, TestSize.Level1)
{
    dialogs_.ShowServiceBindConfirmDialog(SERVICE_PARAMS);
    ASSERT_EQ(ConnectionCount(), 1);
    dialogs_.ShowInputDialogWithUserId(INPUT_PARAMS, SERVICE_USER_ID);
    EXPECT_EQ(ConnectionCount(), 1);
    EXPECT_EQ(peer_->shows, 0);

    EmitConnected(0);
    ExpectDisplay(1, "InputUIExtAbility");
    ASSERT_FALSE(peer_->Payload().empty());
    JsonObject payload(peer_->Payload());
    EXPECT_EQ(payload["targetDeviceName"].Get<std::string>(), INPUT_PARAMS);
    EXPECT_EQ(payload["sysDialogZOrder"].Get<int32_t>(), UPPER_WINDOW_LEVEL);
    EXPECT_FALSE(payload["isServiceBind"].Get<bool>());
    EXPECT_EQ(payload["serviceUserData"].Get<std::string>(), "");
}

HWTEST_F(DmUiLifecycle, BaseThreadDispatchAndClose001, TestSize.Level1)
{
    const auto caller = std::this_thread::get_id();
    dialogs_.ShowConfirmDialog(EMPTY_PARAMS);
    ASSERT_EQ(ConnectionCount(), 1);
    EXPECT_EQ(GetConnectThread(), caller);
    EmitConnected(0);
    ExpectDisplay(1, "ConfirmUIExtAbility");
    dialogs_.CloseDialog();
    EXPECT_EQ(peer_->closes, 1);
    EXPECT_EQ(peer_->CloseThread(), caller);
    EXPECT_EQ(g_closes, 0);

    dialogs_.ShowServiceBindConfirmDialog(EMPTY_PARAMS);
    ExpectDisplay(2, "ConfirmUIExtAbility");
    dialogs_.CloseDialog();

    dialogs_.ShowInputDialog(INPUT_PARAMS);
    ExpectDisplay(3, "InputUIExtAbility");
    dialogs_.CloseDialog();
    EXPECT_EQ(peer_->closes, 3);
    EXPECT_EQ(peer_->CloseThread(), caller);
    dialogs_.Finish();

    dialogs_.ShowPinDialog(PIN_PARAMS);
    ASSERT_TRUE(WaitUntil([] { return ConnectionCount() == 2; }));
    EXPECT_NE(GetConnectThread(), caller);
    EmitConnected(1);
    ExpectDisplay(4, "PincodeUIExtAbility");
    dialogs_.Finish();
    EXPECT_EQ(g_opens, 2);
    EXPECT_EQ(g_closes, 2);
}

HWTEST_F(DmUiLifecycle, CancelWhileConnectingSuppressesLateShow001, TestSize.Level1)
{
    dialogs_.ShowPinDialog(PIN_PARAMS);
    ASSERT_TRUE(WaitUntil([] { return ConnectionCount() == 1; }));
    dialogs_.Finish();
    EXPECT_EQ(g_closes, 0);
    EXPECT_EQ(g_disconnectCalls, 0);

    g_failLoad = true;
    EmitConnected(0);
    ASSERT_TRUE(WaitUntil([] { return g_closes == 1; }));
    EXPECT_EQ(peer_->shows, 0);
    EXPECT_EQ(g_attempts, 1);
    EXPECT_EQ(g_disconnectCalls, 1);
}

HWTEST_F(DmUiLifecycle, CancelWhileConnectingReleasesModuleOnDisconnect001, TestSize.Level1)
{
    dialogs_.ShowConfirmDialog(EMPTY_PARAMS);
    auto connection = GetConnection(0);
    ASSERT_NE(connection, nullptr);
    dialogs_.Finish();
    EXPECT_EQ(g_closes, 0);
    connection->OnAbilityDisconnectDone(AppExecFwk::ElementName(), TARGET_TERMINATED);
    EXPECT_EQ(g_closes, 1);
    EXPECT_EQ(g_attempts, 1);
    EXPECT_EQ(g_disconnectCalls, 0);
}

HWTEST_F(DmUiLifecycle, StaleConnectionCannotReplaceNewBinding001, TestSize.Level1)
{
    dialogs_.ShowPinDialog(PIN_PARAMS);
    ASSERT_TRUE(WaitUntil([] { return ConnectionCount() == 1; }));
    dialogs_.Finish();
    ASSERT_EQ(g_closes, 0);

    dialogs_.ShowInputDialog(INPUT_PARAMS);
    ASSERT_EQ(ConnectionCount(), 2u);
    EmitConnected(0);
    EmitConnected(1);
    ExpectDisplay(1, "InputUIExtAbility");
    ASSERT_TRUE(WaitUntil([] { return g_disconnectCalls == 1 && g_closes == 1; }));
    dialogs_.Finish();
    EXPECT_EQ(g_closes, 2);
    EXPECT_EQ(g_opens, 2);
    EXPECT_EQ(g_disconnectCalls, 2);
}

HWTEST_F(DmUiLifecycle, FinishWaitsForDisconnectBeforeUnloading001, TestSize.Level1)
{
    dialogs_.ShowConfirmDialog(EMPTY_PARAMS);
    ASSERT_EQ(ConnectionCount(), 1u);
    EmitConnected(0);
    ExpectDisplay(1, "ConfirmUIExtAbility");

    g_holdDisconnect = true;
    g_reportDisconnect = true;
    std::thread finish([this] { dialogs_.Finish(); });
    EXPECT_TRUE(WaitUntil([] { return g_disconnectCalls == 1; }));
    EXPECT_EQ(g_closes, 0);
    g_holdDisconnect = false;
    finish.join();

    EXPECT_EQ(g_closes, 1);
}

HWTEST_F(DmUiLifecycle, FinishClosesActiveDialogAndAllowsNextWindow001, TestSize.Level1)
{
    dialogs_.ShowPinDialog(PIN_PARAMS);
    ASSERT_TRUE(WaitUntil([] { return ConnectionCount() == 1; }));
    EmitConnected(0);
    ExpectDisplay(1, "PincodeUIExtAbility");

    dialogs_.Finish();
    EXPECT_EQ(peer_->closes, 1);
    EXPECT_EQ(g_disconnectCalls, 1);
    EXPECT_EQ(g_opens, 1);
    EXPECT_EQ(g_closes, 1);

    dialogs_.ShowInputDialog(INPUT_PARAMS);
    ASSERT_EQ(ConnectionCount(), 2u);
    EmitConnected(1);
    ExpectDisplay(2, "InputUIExtAbility");
    dialogs_.Finish();
    EXPECT_EQ(g_opens, 2);
    EXPECT_EQ(g_closes, 2);
}

HWTEST_F(DmUiLifecycle, FailedFirstLoadCanRetry001, TestSize.Level1)
{
    g_failLoad = true;
    dialogs_.ShowConfirmDialog(EMPTY_PARAMS);
    ASSERT_TRUE(WaitUntil([] { return g_attempts == 1; }));
    dialogs_.Finish();
    g_failLoad = false;
    dialogs_.ShowInputDialog(INPUT_PARAMS);
    ASSERT_TRUE(WaitUntil([] { return ConnectionCount() == 1; }));
    EmitConnected(0);
    ExpectDisplay(1, "InputUIExtAbility");
    dialogs_.Finish();
    ASSERT_TRUE(WaitUntil([] { return g_closes == 1; }));
    EXPECT_EQ(g_opens, 1);
}

HWTEST_F(DmUiLifecycle, IncompleteApiIsClosedAndCanRetry001, TestSize.Level1)
{
    g_missingSymbol = true;
    dialogs_.ShowConfirmDialog(EMPTY_PARAMS);
    ASSERT_TRUE(WaitUntil([] { return g_closes == 1; }));
    g_missingSymbol = false;
    g_missingDisconnect = true;
    dialogs_.ShowConfirmDialog(EMPTY_PARAMS);
    ASSERT_TRUE(WaitUntil([] { return g_closes == 2; }));
    EXPECT_EQ(g_connectCalls, 0);
    g_missingDisconnect = false;
    dialogs_.ShowInputDialog(INPUT_PARAMS);
    ASSERT_TRUE(WaitUntil([] { return ConnectionCount() == 1; }));
    EmitConnected(0);
    ExpectDisplay(1, "InputUIExtAbility");
    dialogs_.Finish();
    ASSERT_TRUE(WaitUntil([] { return g_closes == 3; }));
}

HWTEST_F(DmUiLifecycle, TargetTerminationAllowsNextConnection001, TestSize.Level1)
{
    dialogs_.ShowServiceBindConfirmDialog(SERVICE_PARAMS);
    ASSERT_TRUE(WaitUntil([] { return ConnectionCount() == 1; }));
    EmitConnected(0);
    ExpectDisplay(1, "ConfirmUIExtAbility");
    EXPECT_EQ(g_connectUserId, SERVICE_USER_ID);
    EXPECT_TRUE(JsonObject(peer_->Payload())["isServiceBind"].Get<bool>());
    auto connection = GetConnection(0);
    ASSERT_NE(connection, nullptr);
    connection->OnAbilityDisconnectDone(AppExecFwk::ElementName(), TARGET_TERMINATED);
    dialogs_.ShowInputDialog(INPUT_PARAMS);
    ASSERT_TRUE(WaitUntil([] { return ConnectionCount() == 2; }));
    EXPECT_EQ(g_connectUserId, DEFAULT_USER_ID);
    EmitConnected(1);
    ExpectDisplay(2, "InputUIExtAbility");
    JsonObject input(peer_->Payload());
    EXPECT_EQ(input["deviceName"].Get<std::string>(), "");
    EXPECT_EQ(input["deviceType"].Get<int32_t>(), DEFAULT_DEVICE_TYPE);
    EXPECT_FALSE(input["isServiceBind"].Get<bool>());
    EXPECT_FALSE(input["isProxyBind"].Get<bool>());
    EXPECT_EQ(input["serviceUserData"].Get<std::string>(), "");
    EXPECT_EQ(input["title"].Get<std::string>(), "");
    dialogs_.Finish();
    ASSERT_TRUE(WaitUntil([] { return g_closes == 1; }));
    EXPECT_EQ(g_opens, 1);
}

HWTEST_F(DmUiLifecycle, LateDisconnectKeepsReplacementDialog001, TestSize.Level1)
{
    dialogs_.ShowConfirmDialog(CONFIRM_PARAMS);
    auto previous = GetConnection(0);
    ASSERT_NE(previous, nullptr);
    EmitConnected(0);
    ExpectDisplay(1, "ConfirmUIExtAbility");

    dialogs_.ShowServiceBindConfirmDialog(SERVICE_PARAMS);
    ASSERT_EQ(ConnectionCount(), 2);
    previous->OnAbilityDisconnectDone(AppExecFwk::ElementName(), ERR_OK);
    ffrt::wait();
    EmitConnected(1);
    ExpectDisplay(2, "ConfirmUIExtAbility");

    dialogs_.ShowInputDialogWithUserId(INPUT_PARAMS, SERVICE_USER_ID);
    ExpectDisplay(3, "InputUIExtAbility");
    JsonObject input(peer_->Payload());
    EXPECT_EQ(g_connectUserId, SERVICE_USER_ID);
    EXPECT_EQ(input["serviceUserData"].Get<std::string>(), "");
    EXPECT_FALSE(input["isServiceBind"].Get<bool>());
    EXPECT_EQ(ConnectionCount(), 2);
    EXPECT_EQ(g_opens, 1);
}

HWTEST_F(DmUiLifecycle, FailedConnectAllowsRetryAndFailedDisconnectReleases001, TestSize.Level1)
{
    g_failConnect = true;
    dialogs_.ShowPinDialog(PIN_PARAMS);
    ASSERT_TRUE(WaitUntil([] { return g_connectCalls == 1; }));
    g_failConnect = false;
    dialogs_.ShowInputDialog(INPUT_PARAMS);
    ASSERT_TRUE(WaitUntil([] { return ConnectionCount() == 1; }));
    EmitConnected(0);
    ExpectDisplay(1, "InputUIExtAbility");
    g_failDisconnect = true;
    dialogs_.Finish();
    ASSERT_TRUE(WaitUntil([] { return g_closes == 1; }));
    EXPECT_EQ(g_disconnectCalls, 1);
}
} // namespace OHOS::DistributedHardware

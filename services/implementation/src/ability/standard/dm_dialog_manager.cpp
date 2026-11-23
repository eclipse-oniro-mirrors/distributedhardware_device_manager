/*
 * Copyright (c) 2024-2026 Huawei Device Co., Ltd.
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

#include "dm_dialog_manager.h"

#include <dlfcn.h>
#include <functional>
#include <new>
#include <optional>
#include <utility>

#include "ability_connect_callback_stub.h"
#include "dm_log.h"
#include "dm_ui_api.h"
#include "ffrt.h"
#include "message_parcel.h"
#include "string_ex.h"

namespace OHOS::DistributedHardware {
namespace {
constexpr char UI_LIBRARY[] = "libdm_ui.z.so";
constexpr char UI_BUNDLE[] = "com.ohos.devicemanagerui";
constexpr char CONFIRM_ABILITY[] = "com.ohos.devicemanagerui.ConfirmUIExtAbility";
constexpr char PIN_ABILITY[] = "com.ohos.devicemanagerui.PincodeUIExtAbility";
constexpr char INPUT_ABILITY[] = "com.ohos.devicemanagerui.InputUIExtAbility";
constexpr uint32_t SHOW_DIALOG = 1;
constexpr uint32_t CLOSE_DIALOG = 3;
constexpr int32_t PARCEL_PAIRS = 3;
constexpr uint64_t CANCEL_CONNECT_TIMEOUT_US = 15'000'000;
constexpr int32_t UI_FAILURE = -1;

class UiModule {
public:
    UiModule(void *handle, const DmUiApi &api) : handle_(handle), api_(api)
    {
    }
    ~UiModule()
    {
        const int result = dlclose(handle_);
        LOGI("UI_SO dlclose result=%{public}d", result);
    }

    static std::shared_ptr<UiModule> Acquire()
    {
        static std::mutex mutex;
        static std::weak_ptr<UiModule> current;
        std::lock_guard lock(mutex);
        if (auto module = current.lock()) {
            return module;
        }
        void *handle = dlopen(UI_LIBRARY, RTLD_NOW | RTLD_LOCAL);
        if (handle == nullptr) {
            LOGE("UI_SO dlopen failed %{public}s", dlerror());
            return nullptr;
        }
        LOGI("UI_SO dlopen success");
        auto getApi = reinterpret_cast<GetDmUiApi>(dlsym(handle, DM_UI_API_SYMBOL));
        const auto *api = getApi != nullptr ? getApi() : nullptr;
        if (api == nullptr || api->version != DM_UI_API_VERSION || api->prepare == nullptr || api->connect == nullptr ||
            api->disconnect == nullptr) {
            LOGE("UI_SO invalid function table");
            const int result = dlclose(handle);
            LOGI("UI_SO dlclose result=%{public}d", result);
            return nullptr;
        }
        auto module = std::make_shared<UiModule>(handle, *api);
        current = module;
        return module;
    }

    const DmUiApi &Api() const
    {
        return api_;
    }

private:
    void *const handle_;
    const DmUiApi api_;
};
} // namespace

struct DmUiBinding {
    std::shared_ptr<UiModule> module;
    int32_t userId = -1;
};

class __attribute__((visibility("hidden"))) DmDialogManager::DialogAbilityConnection
    : public AAFwk::AbilityConnectionStub {
public:
    void OnAbilityConnectDone(
        const AppExecFwk::ElementName &, const sptr<IRemoteObject> &remote, int32_t result) override;
    void OnAbilityDisconnectDone(const AppExecFwk::ElementName &, int32_t result) override;
    // Set and cleared only by the host queue. Closing during Connect needs one late Disconnect.
    std::optional<std::shared_ptr<UiModule>> cancelledConnect;
};

namespace {
using Binding = std::shared_ptr<DmUiBinding>;
struct Presentation {
    DmDialogType type;
    std::string payload;
};

const char *AbilityName(DmDialogType type)
{
    if (type == DmDialogType::PIN) {
        return PIN_ABILITY;
    }
    if (type == DmDialogType::INPUT) {
        return INPUT_ABILITY;
    }
    return CONFIRM_ABILITY;
}

} // namespace

class __attribute__((visibility("hidden"))) UiHost {
    using Connection = DmDialogManager::DialogAbilityConnection;

    struct DialogSession {
        Binding binding;
        int32_t userId;
        std::optional<Presentation> presentation;
        sptr<Connection> connection;
        sptr<IRemoteObject> remote;
    };

public:
    static UiHost &Get()
    {
        static UiHost host;
        return host;
    }

    void Post(std::function<void()> task)
    {
        queue_.submit(std::move(task));
    }

    void Display(const Binding &binding, DmDialogType type, const std::string &param)
    {
        if (binding->module == nullptr) {
            binding->module = UiModule::Acquire();
            if (binding->module == nullptr) {
                return;
            }
        }
        int32_t userId = binding->userId;
        std::string payload;
        auto writePayload = [](void *output, const char *data, size_t size) {
            if (output != nullptr && data != nullptr) {
                static_cast<std::string *>(output)->assign(data, size);
            }
        };
        if (binding->module->Api().prepare(type, param.data(), param.size(), &userId, writePayload, &payload) !=
            ERR_OK) {
            LOGE("UI prepare failed");
            return;
        }
        binding->userId = userId;
        if (session_ && session_->binding == binding && session_->userId == userId) {
            if (session_->presentation && session_->presentation->type != type) {
                ClosePresentation(*session_);
            }
            session_->presentation = Presentation{type, std::move(payload)};
            if (session_->remote != nullptr) {
                ShowWindow();
            }
            return;
        }

        DisconnectSession();
        sptr<Connection> connection = new (std::nothrow) Connection;
        if (connection == nullptr) {
            return;
        }
        session_.emplace(DialogSession{binding, userId, Presentation{type, std::move(payload)}, connection, nullptr});
        int32_t result =
            binding->module->Api().connect(static_cast<AAFwk::IAbilityConnection *>(connection.GetRefPtr()), userId);
        if (result != ERR_OK) {
            LOGE("UI connect failed result=%{public}d", result);
            session_.reset();
        }
    }

    void Close(const Binding &binding, DmDialogType type)
    {
        if (!session_ || session_->binding != binding || !session_->presentation) {
            return;
        }
        auto visibleType = session_->presentation->type;
        if (visibleType == type || (type == DmDialogType::CONFIRM && visibleType == DmDialogType::SERVICE_CONFIRM)) {
            ClosePresentation(*session_);
        }
    }

    void Finish(const Binding &binding)
    {
        if (session_ && session_->binding == binding) {
            DisconnectSession();
        }
        binding->module.reset();
    }

    void OnConnected(const sptr<Connection> &connection, const sptr<IRemoteObject> &remote, int32_t result)
    {
        if (connection == nullptr) {
            return;
        }
        if (connection->cancelledConnect) {
            auto module = std::move(*connection->cancelledConnect);
            connection->cancelledConnect.reset();
            if (result == ERR_OK) {
                Disconnect(module != nullptr ? module : UiModule::Acquire(), connection);
            }
            return;
        }
        if (!session_ || session_->connection != connection) {
            return;
        }
        if (result != ERR_OK || remote == nullptr) {
            LOGW("UI connect callback failed result=%{public}d", result);
            if (result == ERR_OK) {
                Disconnect(session_->binding->module, connection);
            }
            session_.reset();
            return;
        }
        session_->remote = remote;
        if (session_->presentation) {
            ShowWindow();
        }
    }

    void OnDisconnected(const sptr<Connection> &connection)
    {
        if (connection != nullptr) {
            connection->cancelledConnect.reset();
        }
        if (session_ && session_->connection == connection) {
            session_.reset();
        }
    }

private:
    static int32_t SendDialogRequest(const DialogSession &session, uint32_t command)
    {
        if (session.remote == nullptr) {
            return UI_FAILURE;
        }
        MessageParcel data;
        MessageParcel reply;
        MessageOption option;
        if (command == SHOW_DIALOG) {
            if (!session.presentation || !data.WriteInt32(PARCEL_PAIRS) || !data.WriteString16(u"bundleName") ||
                !data.WriteString16(Str8ToStr16(UI_BUNDLE)) || !data.WriteString16(u"abilityName") ||
                !data.WriteString16(Str8ToStr16(AbilityName(session.presentation->type))) ||
                !data.WriteString16(u"parameters") || !data.WriteString16(Str8ToStr16(session.presentation->payload))) {
                LOGE("UI show parcel write failed");
                return UI_FAILURE;
            }
        }
        return session.remote->SendRequest(command, data, reply, option);
    }

    static void Disconnect(const std::shared_ptr<UiModule> &module, const sptr<Connection> &connection)
    {
        if (module == nullptr || connection == nullptr) {
            return;
        }
        int32_t result = module->Api().disconnect(static_cast<AAFwk::IAbilityConnection *>(connection.GetRefPtr()));
        if (result != ERR_OK) {
            LOGW("UI disconnect failed result=%{public}d", result);
        }
    }

    void ShowWindow()
    {
        int32_t result = SendDialogRequest(*session_, SHOW_DIALOG);
        if (result != ERR_OK) {
            LOGE("UI show failed result=%{public}d", result);
            DisconnectSession();
        }
    }

    static void ClosePresentation(DialogSession &session)
    {
        if (!session.presentation) {
            return;
        }
        session.presentation.reset();
        if (session.remote == nullptr) {
            return;
        }
        int32_t result = SendDialogRequest(session, CLOSE_DIALOG);
        if (result != ERR_OK) {
            LOGW("UI close failed result=%{public}d", result);
        }
    }

    void DisconnectSession()
    {
        if (!session_) {
            return;
        }
        DialogSession closing = std::move(*session_);
        session_.reset();
        ClosePresentation(closing);
        if (closing.remote != nullptr) {
            Disconnect(closing.binding->module, closing.connection);
            return;
        }

        // AbilityManager rejects Disconnect before the connection is established.
        if (closing.connection == nullptr || closing.binding->module == nullptr) {
            return;
        }
        closing.connection->cancelledConnect = closing.binding->module;
        wptr<Connection> pending(closing.connection);
        queue_.submit(
            [pending]() {
                auto connection = pending.promote();
                if (connection != nullptr && connection->cancelledConnect && *connection->cancelledConnect != nullptr) {
                    LOGW("UI cancelled connect callback timed out; release library reference");
                    connection->cancelledConnect->reset();
                }
            },
            ffrt::task_attr().delay(CANCEL_CONNECT_TIMEOUT_US));
    }

    std::optional<DialogSession> session_;
    ffrt::queue queue_{"dmUiHost"};
};

void DmDialogManager::DialogAbilityConnection::OnAbilityConnectDone(
    const AppExecFwk::ElementName &, const sptr<IRemoteObject> &remote, int32_t result)
{
    sptr<DialogAbilityConnection> connection(this);
    UiHost::Get().Post([connection, remote, result]() { UiHost::Get().OnConnected(connection, remote, result); });
}

void DmDialogManager::DialogAbilityConnection::OnAbilityDisconnectDone(const AppExecFwk::ElementName &, int32_t)
{
    sptr<DialogAbilityConnection> connection(this);
    UiHost::Get().Post([connection]() { UiHost::Get().OnDisconnected(connection); });
}

DmDialogManager::~DmDialogManager()
{
    Finish();
}

void DmDialogManager::ShowConfirmDialog(const std::string &param)
{
    Display(DmDialogType::CONFIRM, param);
}

void DmDialogManager::ShowServiceBindConfirmDialog(const std::string &param)
{
    Display(DmDialogType::SERVICE_CONFIRM, param);
}

void DmDialogManager::ShowPinDialog(const std::string &param)
{
    Display(DmDialogType::PIN, param);
}

void DmDialogManager::ShowInputDialog(const std::string &param)
{
    Display(DmDialogType::INPUT, param);
}

void DmDialogManager::Display(DmDialogType type, const std::string &param)
{
    std::lock_guard lock(mutex_);
    if (binding_ == nullptr) {
        binding_ = std::make_shared<DmUiBinding>();
    }
    UiHost::Get().Post([binding = binding_, type, param]() { UiHost::Get().Display(binding, type, param); });
}

void DmDialogManager::CloseDialog(DmDialogType type)
{
    std::lock_guard lock(mutex_);
    if (binding_ != nullptr) {
        UiHost::Get().Post([binding = binding_, type]() { UiHost::Get().Close(binding, type); });
    }
}

void DmDialogManager::Finish()
{
    std::lock_guard lock(mutex_);
    if (binding_ != nullptr) {
        UiHost::Get().Post([binding = std::move(binding_)]() { UiHost::Get().Finish(binding); });
    }
}

} // namespace OHOS::DistributedHardware

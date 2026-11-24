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

#ifndef OHOS_DM_UI_API_H
#define OHOS_DM_UI_API_H

#include <cstddef>
#include <cstdint>

namespace OHOS::DistributedHardware {
enum class DmDialogType : int32_t { CONFIRM, SERVICE_CONFIRM, PIN, INPUT };
constexpr char DM_UI_API_SYMBOL[] = "DmGetUiApi";

// Arguments are borrowed only for the duration of each call.
using WriteUiPayload = void (*)(void *, const char *, size_t);
struct DmUiApi {
    int32_t (*prepare)(DmDialogType, const char *, size_t, int32_t *, WriteUiPayload, void *);
    // connection points to a host-owned sptr<AAFwk::IAbilityConnection>.
    int32_t (*connect)(const void *connection, int32_t userId);
    int32_t (*disconnect)(const void *connection);
};
using GetDmUiApi = const DmUiApi *(*)();
} // namespace OHOS::DistributedHardware

extern "C" const OHOS::DistributedHardware::DmUiApi *DmGetUiApi();
#endif // OHOS_DM_UI_API_H

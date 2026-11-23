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

#include "dm_dialog_manager.h"

namespace OHOS::DistributedHardware {
constexpr char DM_UI_API_SYMBOL[] = "DmGetUiApi";
constexpr uint32_t DM_UI_API_VERSION = 1;

// The host owns the connection and output data. Arguments are borrowed only during synchronous calls.
using WriteUiPayload = void (*)(void *, const char *, size_t);
struct DmUiApi {
    uint32_t version;
    int32_t (*prepare)(DmDialogType, const char *, size_t, int32_t *, WriteUiPayload, void *);
    int32_t (*connect)(void *, int32_t);
    int32_t (*disconnect)(void *);
};
using GetDmUiApi = const DmUiApi *(*)();
} // namespace OHOS::DistributedHardware

extern "C" const OHOS::DistributedHardware::DmUiApi *DmGetUiApi();
#endif // OHOS_DM_UI_API_H

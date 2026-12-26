/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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
#include "dm_freeze_process_refactor.h"

#include <algorithm>

#include "app_manager.h"
#include "datetime_ex.h"
#include "dm_anonymous.h"
#include "dm_error_type.h"
#include "dm_log.h"
#include "json_object.h"

namespace OHOS {
namespace DistributedHardware {
namespace {
constexpr const char* BIND_FAILED_EVENTS_KEY = "bindFailedEvents";
constexpr const char* FREEZE_STATE_KEY = "freezeState";
constexpr const char* START_FREEZE_TIME_KEY = "startFreezeTimeStamp";
constexpr const char* STOP_FREEZE_TIME_KEY = "stopFreezeTimeStamp";
constexpr const char* FAILED_TIMES_STAMPS_KEY = "failedTimeStamps";
constexpr const char* FREEZE_TIMES_STAMPS_KEY = "freezeTimeStamps";
constexpr const char* IS_NEED_FREEZE = "IsNeedFreeze";
constexpr const char* NEED_FREEZE = "0";
constexpr const char* NO_NEED_FREEZE = "1";
constexpr int32_t MAX_CONTINUOUS_BIND_FAILED_NUM = 2;
constexpr int64_t CONTINUEOUS_FAILED_INTERVAL = 6 * 60;
constexpr int64_t DATA_REFRESH_INTERVAL = 20 * 60;
constexpr int64_t NOT_FREEZE_DURATION_SEC = 0;
constexpr int64_t FIRST_FREEZE_DURATION_SEC = 60;
constexpr int64_t SECOND_FREEZE_DURATION_SEC = 3 * 60;
constexpr int64_t THIRD_FREEZE_DURATION_SEC = 5 * 60;
constexpr int64_t MAX_FREEZE_DURATION_SEC = 10 * 60;
} // namespace

DM_IMPLEMENT_SINGLE_INSTANCE(FreezeProcess);

int32_t FreezeProcess::SyncFreezeData()
{
    LOGI("called");
    std::string freezeStatesValue;
    int32_t ret = KVAdapterManager::GetInstance().GetFreezeData(FREEZE_STATE_KEY, freezeStatesValue);
    if (ret != DM_OK) {
        LOGE("Get freeze states data failed, ret: %{public}d", ret);
        return ret;
    }
    DeviceFreezeState freezeStateObj;
    ret = ConvertJsonToDeviceFreezeState(freezeStatesValue, freezeStateObj);
    if (ret != DM_OK) {
        LOGE("ConvertJsonToDeviceFreezeState, ret: %{public}d", ret);
        return ret;
    }
    {
        std::lock_guard<ffrt::mutex> lock(freezeStateCacheMtx_);
        freezeStateCache_ = freezeStateObj;
    }
    std::string bindFailedEventsValue;
    ret = KVAdapterManager::GetInstance().GetFreezeData(BIND_FAILED_EVENTS_KEY, bindFailedEventsValue);
    if (ret != DM_OK) {
        LOGE("Get bind failed events data failed, ret: %{public}d", ret);
        return ret;
    }
    BindFailedEvents bindFailedEventsObj;
    ret = ConvertJsonToBindFailedEvents(bindFailedEventsValue, bindFailedEventsObj);
    if (ret != DM_OK) {
        LOGE("ConvertJsonToBindFailedEvents, ret: %{public}d", ret);
        return ret;
    }
    std::lock_guard<ffrt::mutex> lock(bindFailedEventsCacheMtx_);
    bindFailedEventsCache_ = bindFailedEventsObj;
    LOGI("Sync freeze data success");
    return DM_OK;
}

int32_t FreezeProcess::ConvertJsonToDeviceFreezeState(const std::string &result, DeviceFreezeState &freezeStateObj)
{
    if (result.empty()) {
        LOGE("result is empty");
        return ERR_DM_FAILED;
    }
    JsonObject resultJson(result);
    if (resultJson.IsDiscarded()) {
        LOGE("resultJson parse failed");
        return ERR_DM_FAILED;
    }
    if (IsInt64(resultJson, START_FREEZE_TIME_KEY)) {
        freezeStateObj.startFreezeTimeStamp = resultJson[START_FREEZE_TIME_KEY].Get<int64_t>();
    }
    if (IsInt64(resultJson, STOP_FREEZE_TIME_KEY)) {
        freezeStateObj.stopFreezeTimeStamp = resultJson[STOP_FREEZE_TIME_KEY].Get<int64_t>();
    }
    LOGI("success");
    return DM_OK;
}

int32_t FreezeProcess::ConvertJsonToBindFailedEvents(const std::string &result, BindFailedEvents &bindFailedEventsObj)
{
    if (result.empty()) {
        LOGE("result is empty");
        return ERR_DM_FAILED;
    }
    JsonObject resultJson(result);
    if (resultJson.IsDiscarded()) {
        LOGE("resultJson parse failed");
        return ERR_DM_FAILED;
    }
    if (IsArray(resultJson, FAILED_TIMES_STAMPS_KEY)) {
        std::vector<int64_t> failedTimeStampsTmp;
        resultJson[FAILED_TIMES_STAMPS_KEY].Get(failedTimeStampsTmp);
        bindFailedEventsObj.failedTimeStamps = failedTimeStampsTmp;
    }
    if (IsArray(resultJson, FREEZE_TIMES_STAMPS_KEY)) {
        std::vector<int64_t> freezeTimeStampsTmp;
        resultJson[FREEZE_TIMES_STAMPS_KEY].Get(freezeTimeStampsTmp);
        bindFailedEventsObj.freezeTimeStamps = freezeTimeStampsTmp;
    }
    LOGI("success");
    return DM_OK;
}

bool FreezeProcess::IsFrozen(int64_t &remainingFrozenTime)
{
    remainingFrozenTime = 0;
    {
        std::lock_guard<ffrt::mutex> lock(isSyncedMtx_);
        if (!isSynced_) {
            if (SyncFreezeData() != DM_OK) {
                LOGE("SyncFreezeData failed, freeze state may be stale");
            }
            isSynced_ = true;
        }
    }
    int64_t stopFreezeTimeStamp = 0;
    {
        std::lock_guard<ffrt::mutex> lock(freezeStateCacheMtx_);
        if (bindFailedEventsCache_.IsEmpty()) {
            LOGI("bindFailedEventsCache is empty");
            return false;
        }
        stopFreezeTimeStamp = freezeStateCache_.stopFreezeTimeStamp;
    }
    int64_t nowTime = GetSecondsSince1970ToNow();
    bool isFrozen = nowTime <= stopFreezeTimeStamp;
    if (isFrozen) {
        remainingFrozenTime = stopFreezeTimeStamp - nowTime;
    }
    if (CleanFreezeRecord(nowTime) != DM_OK) {
        LOGE("CleanFreezeRecord failed");
    }
    return isFrozen;
}

int32_t FreezeProcess::CleanFreezeRecord(int64_t nowTime)
{
    int64_t reservedDataTimeStamp = nowTime - DATA_REFRESH_INTERVAL;
    if (CleanBindFailedEvents(reservedDataTimeStamp) != DM_OK) {
        LOGE("CleanBindFailedEvents failed");
        return ERR_DM_FAILED;
    }
    if (CleanFreezeState(reservedDataTimeStamp) != DM_OK) {
        LOGE("CleanFreezeState failed");
        return ERR_DM_FAILED;
    }
    LOGI("success");
    return DM_OK;
}
} // namespace DistributedHardware
} // namespace OHOS

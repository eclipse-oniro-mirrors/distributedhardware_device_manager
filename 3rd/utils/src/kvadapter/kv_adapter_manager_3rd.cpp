/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
#include "kv_adapter_manager_3rd.h"

#include "dm_anonymous_3rd.h"
#include "dm_error_type_3rd.h"
#include "dm_log_3rd.h"

namespace OHOS {
namespace DistributedHardware {
namespace {
constexpr const char* KV2_STORE_ID = "dm_kv_store_3rd";
}

DM_IMPLEMENT_SINGLE_INSTANCE_3RD(KVAdapterManager3rd);

int32_t KVAdapterManager3rd::Init()
{
    LOGI("Init Kv-Adapter manager 3rd");
    std::lock_guard<ffrt::mutex> lock(kvAdapterMtx_);
    if (isInited_.load() && kvAdapter_ != nullptr) {
        LOGI("kvAdapter2 isInited");
        return DM_OK;
    }
    kvAdapter_ = std::make_shared<KVAdapter>();
    KVAdapterConfig kv2Config;
    kv2Config.storeId = KV2_STORE_ID;
    int32_t ret = kvAdapter_->Init(kv2Config);
    if (ret != DM_OK) {
        LOGE("kv adapter init 3rd failed");
        kvAdapter_.reset();
        return ret;
    }
    isInited_.store(true);
    LOGI("kv adapter 3rd inited, storeId: %{public}s", KV2_STORE_ID);
    return DM_OK;
}

void KVAdapterManager3rd::UnInit()
{
    LOGI("Uninit Kv-Adapter manager 3rd");
    if (!isInited_.load()) {
        LOGI("kvAdapter2 not inited, skip UnInit");
        return;
    }
    std::lock_guard<ffrt::mutex> lock(kvAdapterMtx_);
    if (kvAdapter_ != nullptr) {
        kvAdapter_->UnInit();
        kvAdapter_ = nullptr;
    }
    isInited_.store(false);
    LOGI("kv adapter 3rd uninited");
}

void KVAdapterManager3rd::ReInit()
{
    LOGI("ReInit kv adapter manager 3rd");
}

int32_t KVAdapterManager3rd::PutByKey(const std::string &key, const std::string &value)
{
    CHECK_NULL_RETURN(kvAdapter_, ERR_DM_POINT_NULL);
    return kvAdapter_->Put(key, value);
}

int32_t KVAdapterManager3rd::Get(const std::string &key, std::string &value)
{
    CHECK_NULL_RETURN(kvAdapter_, ERR_DM_POINT_NULL);
    return kvAdapter_->Get(key, value);
}

int32_t KVAdapterManager3rd::GetAllByPrefix(const std::string &prefix,
                                            std::map<std::string, std::string> &acls)
{
    CHECK_NULL_RETURN(kvAdapter_, ERR_DM_POINT_NULL);
    return kvAdapter_->GetAllByPrefix(prefix, acls);
}

int32_t KVAdapterManager3rd::DeleteByKey(const std::string &key)
{
    CHECK_NULL_RETURN(kvAdapter_, ERR_DM_POINT_NULL);
    return kvAdapter_->Delete(key);
}
} // namespace DistributedHardware
} // namespace OHOS

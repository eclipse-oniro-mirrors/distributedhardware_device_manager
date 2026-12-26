/*
 * Copyright (c) 2024-2026 Huawei Device Co., Ltd.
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

#ifndef OHOS_DM_KV_ADAPTER_REFACTOR_H
#define OHOS_DM_KV_ADAPTER_REFACTOR_H

#ifndef DM_EXPORT
#define DM_EXPORT __attribute__ ((visibility ("default")))
#endif

#include <atomic>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "distributed_kv_data_manager.h"
#include "ffrt.h"
#include "ikv_adapter.h"
#include "kvstore_death_recipient.h"
#include "kvstore_observer.h"

namespace OHOS {
namespace DistributedHardware {

class DM_EXPORT KVAdapter : public IKVAdapter {
public:
    KVAdapter() = default;
    virtual ~KVAdapter() = default;

    int32_t Init(const KVAdapterConfig &config) override;
    bool UnInit(bool allowDestroy = true) override;
    int32_t ReInit() override;
    int32_t Put(const std::string &key, const std::string &value) override;
    int32_t Get(const std::string &key, std::string &value) override;
    int32_t DeleteKvStore() override;
    int32_t DeleteByAppId(const std::string &appId, const std::string &prefix) override;
    int32_t DeleteBatch(const std::vector<std::string> &keys) override;
    int32_t Delete(const std::string &key) override;
    int32_t GetAllOstypeData(const std::string &key, std::vector<std::string> &values) override;
    int32_t GetOstypeCountByPrefix(const std::string &prefix, int32_t &count) override;
    int32_t GetAllByPrefix(const std::string &prefix,
                         std::map<std::string, std::string> &values) override;

private:
    DistributedKv::Status GetLocalKvStorePtr();

private:
    KVAdapterConfig config_;
    DistributedKv::AppId appId_;
    DistributedKv::StoreId storeId_;
    std::shared_ptr<DistributedKv::SingleKvStore> kvStorePtr_ = nullptr;
    ffrt::mutex kvAdapterMutex_;
    std::atomic<bool> isInited_ = false;
    DistributedKv::DataType dataType_ = DistributedKv::DataType::TYPE_STATICS;

    static DistributedKv::DistributedKvDataManager kvDataMgr_;
    static ffrt::mutex kvDataMgrMutex_;
    static std::atomic<int32_t> kvDataMgrRefCnt_;
    static std::atomic<bool> kvDataMgrInited_;
};

DM_EXPORT extern "C" IKVAdapter* CreateKVAdapter();

} // namespace DistributedHardware
} // namespace OHOS
#endif // OHOS_DM_KV_ADAPTER_REFACTOR_H

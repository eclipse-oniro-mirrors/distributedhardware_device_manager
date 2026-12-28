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

#include "kv_adapter_refactor.h"

#include <cinttypes>
#include <mutex>
#include <securec.h>
#include <unistd.h>

#include "datetime_ex.h"
#include "string_ex.h"

#include "data_query.h"
#include "dm_anonymous.h"
#include "dm_error_type.h"
#include "dm_log.h"
#include "ffrt.h"
#include "json_object.h"

namespace OHOS {
namespace DistributedHardware {
using namespace OHOS::DistributedKv;

DistributedKvDataManager KVAdapter::kvDataMgr_;
ffrt::mutex KVAdapter::kvDataMgrMutex_;
std::atomic<int32_t> KVAdapter::kvDataMgrRefCnt_{0};
std::atomic<bool> KVAdapter::kvDataMgrInited_{false};

namespace {
    constexpr uint32_t MAX_BATCH_SIZE = 128;
    constexpr int32_t MAX_STRING_LEN = 4096;
    constexpr int32_t MAX_INIT_RETRY_TIMES = 20;
    constexpr int32_t INIT_RETRY_SLEEP_INTERVAL = 200 * 1000;
    constexpr int32_t UNINIT_DESTROY_SLEEP = 5 * 1000;
    constexpr uint32_t DM_OSTYPE_PREFIX_LEN = 16;
    const char* PEER_UDID = "peer_udid";
    const char* PEER_OSTYPE = "peer_ostype";
    const char* TIME_STAMP = "time_stamp";

    void ClearSensitiveString(std::string &sensitiveStr)
    {
        if (!sensitiveStr.empty()) {
            (void)memset_s(const_cast<char *>(sensitiveStr.data()), sensitiveStr.size(), 0, sensitiveStr.size());
        }
        sensitiveStr.clear();
    }
}

int32_t KVAdapter::Init(const KVAdapterConfig &config)
{
    LOGI("Init local DB, storeId: %{public}s, dataType: %{public}d",
        config.storeId.c_str(), static_cast<int32_t>(dataType_));
    if (isInited_.load()) {
        LOGI("Local DB already inited, storeId: %{public}s", config.storeId.c_str());
        return DM_OK;
    }
    config_ = config;
    appId_.appId = config_.appId;
    storeId_.storeId = config_.storeId;
    std::lock_guard<ffrt::mutex> lock(kvAdapterMutex_);
    int32_t tryTimes = MAX_INIT_RETRY_TIMES;
    while (tryTimes > 0) {
        DistributedKv::Status status = GetLocalKvStorePtr();
        if (status == DistributedKv::Status::SUCCESS && kvStorePtr_) {
            LOGI("KvStorePtr Success, storeId: %{public}s", config_.storeId.c_str());
            isInited_.store(true);
            kvDataMgrRefCnt_.fetch_add(1, std::memory_order_acq_rel);
            return DM_OK;
        }
        LOGE("CheckKvStore, left times: %{public}d, status: %{public}d", tryTimes, status);
        if (status == DistributedKv::Status::STORE_META_CHANGED ||
            status == DistributedKv::Status::SECURITY_LEVEL_ERROR ||
            status == DistributedKv::Status::DATA_CORRUPTED) {
            LOGE("init db error, remove and rebuild it");
            DeleteKvStore();
        }
        ffrt_usleep(INIT_RETRY_SLEEP_INTERVAL);
        tryTimes--;
    }
    CHECK_NULL_RETURN(kvStorePtr_, ERR_DM_INIT_FAILED);
    isInited_.store(true);
    kvDataMgrRefCnt_.fetch_add(1, std::memory_order_acq_rel);
    return DM_OK;
}

//LCOV_EXCL_START
bool KVAdapter::UnInit(bool allowDestroy)
{
    LOGI("KVAdapter UnInit, storeId: %{public}s, allowDestroy: %{public}d", config_.storeId.c_str(),
        static_cast<int32_t>(allowDestroy));
    if (!isInited_.load()) {
        return allowDestroy && kvDataMgrRefCnt_.load() == 0 && !kvDataMgrInited_.load();
    }
    bool destroyOk = true;
    std::lock_guard<ffrt::mutex> lock(kvAdapterMutex_);
    DistributedKv::Status closeStatus;
    {
        std::lock_guard<ffrt::mutex> dataMgrLock(kvDataMgrMutex_);
        closeStatus = kvDataMgr_.CloseKvStore(appId_, storeId_);
        bool lastAdapter = (kvDataMgrRefCnt_.fetch_sub(1, std::memory_order_acq_rel) == 1);
        if (lastAdapter && allowDestroy && kvDataMgrInited_.load()) {
            LOGI("KVAdapter call Destroy, storeId: %{public}s", config_.storeId.c_str());
            destroyOk = kvDataMgr_.Destroy();
            if (destroyOk) {
                kvDataMgrInited_.store(false);
                ffrt_usleep(UNINIT_DESTROY_SLEEP);
            } else {
                LOGI("kvDataMgr Destroy failed, keep kv library loaded, storeId: %{public}s", config_.storeId.c_str());
            }
        } else if (lastAdapter && !allowDestroy) {
            LOGI("skip Destroy because kv2 is resident, storeId: %{public}s", config_.storeId.c_str());
        }
    }
    if (closeStatus != DistributedKv::Status::SUCCESS) {
        LOGE("CloseKvStore failed, storeId: %{public}s, status: %{public}d",
            config_.storeId.c_str(), static_cast<int32_t>(closeStatus));
    } else {
        LOGI("CloseKvStore success, storeId: %{public}s", config_.storeId.c_str());
    }
    kvStorePtr_.reset();
    kvStorePtr_ = nullptr;
    isInited_.store(false);
    return allowDestroy && destroyOk && kvDataMgrRefCnt_.load() == 0;
}

int32_t KVAdapter::ReInit()
{
    LOGI("KVAdapter ReInit, storeId: %{public}s", config_.storeId.c_str());
    KVAdapterConfig savedConfig = config_;
    UnInit();
    return Init(savedConfig);
}
//LCOV_EXCL_STOP

int32_t KVAdapter::Put(const std::string &key, const std::string &value)
{
    if (key.empty() || key.size() > MAX_STRING_LEN || value.empty() || value.size() > MAX_STRING_LEN) {
        LOGE("Param is invalid!");
        return ERR_DM_FAILED;
    }
    DistributedKv::Status status;
    {
        std::lock_guard<ffrt::mutex> lock(kvAdapterMutex_);
        CHECK_NULL_RETURN(kvStorePtr_, ERR_DM_POINT_NULL);

        DistributedKv::Key kvKey(key);
        DistributedKv::Value kvValue(value);
        status = kvStorePtr_->Put(kvKey, kvValue);
    }
    if (status != DistributedKv::Status::SUCCESS) {
        LOGE("kv to db failed, ret: %{public}d", status);
        return ERR_DM_FAILED;
    }
    return DM_OK;
}

int32_t KVAdapter::Get(const std::string &key, std::string &value)
{
    LOGI("data by key: %{public}s", GetAnonyString(key).c_str());
    DistributedKv::Key kvKey(key);
    DistributedKv::Value kvValue;
    DistributedKv::Status status;
    {
        std::lock_guard<ffrt::mutex> lock(kvAdapterMutex_);
        CHECK_NULL_RETURN(kvStorePtr_, ERR_DM_POINT_NULL);
        status = kvStorePtr_->Get(kvKey, kvValue);
    }
    if (status != DistributedKv::Status::SUCCESS) {
        LOGE("data from kv failed, key: %{public}s", GetAnonyString(key).c_str());
        return ERR_DM_FAILED;
    }
    value = kvValue.ToString();
    return DM_OK;
}

DistributedKv::Status KVAdapter::GetLocalKvStorePtr()
{
    DistributedKv::Options options = {
        .createIfMissing = true,
        .encrypt = config_.encrypt,
        .autoSync = config_.autoSync,
        .securityLevel = DistributedKv::SecurityLevel::S1,
        .area = DistributedKv::EL1,
        .kvStoreType = DistributedKv::KvStoreType::SINGLE_VERSION,
        .baseDir = config_.baseDir
    };
    std::lock_guard<ffrt::mutex> lock(kvDataMgrMutex_);
    if (!kvDataMgrInited_.load()) {
        if (!kvDataMgr_.Init()) {
            LOGE("kvDataMgr Init failed");
            return DistributedKv::Status::ERROR;
        }
        kvDataMgrInited_.store(true);
        LOGI("kvDataMgr Init success");
    }
    DistributedKv::Status status = kvDataMgr_.GetSingleKvStore(options, appId_, storeId_, kvStorePtr_);
    return status;
}

//LCOV_EXCL_START
int32_t KVAdapter::DeleteKvStore()
{
    LOGI("Delete KvStore, storeId: %{public}s", config_.storeId.c_str());
    std::lock_guard<ffrt::mutex> lock(kvDataMgrMutex_);
    kvDataMgr_.CloseKvStore(appId_, storeId_);
    kvDataMgr_.DeleteKvStore(appId_, storeId_, config_.baseDir);
    return DM_OK;
}

int32_t KVAdapter::DeleteByAppId(const std::string &appId, const std::string &prefix)
{
    if (appId.empty()) {
        LOGE("appId is empty");
        return ERR_DM_FAILED;
    }
    std::vector<DistributedKv::Entry> localEntries;
    {
        std::lock_guard<ffrt::mutex> lock(kvAdapterMutex_);
        if (kvStorePtr_ == nullptr) {
            LOGE("kvStoragePtr_ is null");
            return ERR_DM_POINT_NULL;
        }
        if (kvStorePtr_->GetEntries(prefix + appId, localEntries) != DistributedKv::Status::SUCCESS) {
            LOGE("Get entrys from DB failed.");
            return ERR_DM_FAILED;
        }
    }
    std::vector<std::string> delKeys;
    for (const auto &entry : localEntries) {
        delKeys.emplace_back(entry.key.ToString());
    }
    int32_t ret = DeleteBatch(delKeys);
    for (auto &delKey : delKeys) {
        ClearSensitiveString(delKey);
    }
    return ret;
}

int32_t KVAdapter::DeleteBatch(const std::vector<std::string> &keys)
{
    if (keys.empty()) {
        LOGE("keys size(%{public}zu) is invalid!", keys.size());
        return ERR_DM_FAILED;
    }
    uint32_t keysSize = static_cast<uint32_t>(keys.size());
    std::vector<std::vector<DistributedKv::Key>> delKeyBatches;
    for (uint32_t i = 0; i < keysSize; i += MAX_BATCH_SIZE) {
        uint32_t end = (i + MAX_BATCH_SIZE) > keysSize ? keysSize : (i + MAX_BATCH_SIZE);
        auto batch = std::vector<std::string>(keys.begin() + i, keys.begin() + end);
        std::vector<DistributedKv::Key> delKeys;
        for (auto item : batch) {
            DistributedKv::Key key(item);
            delKeys.emplace_back(key);
        }
        delKeyBatches.emplace_back(delKeys);
    }

    {
        std::lock_guard<ffrt::mutex> lock(kvAdapterMutex_);
        if (kvStorePtr_ == nullptr) {
            LOGE("kvStorePtr is nullptr!");
            return ERR_DM_POINT_NULL;
        }
        for (auto delKeys : delKeyBatches) {
            DistributedKv::Status status = kvStorePtr_->DeleteBatch(delKeys);
            if (status != DistributedKv::Status::SUCCESS) {
                LOGE("failed!");
                return ERR_DM_FAILED;
            }
        }
    }
    return DM_OK;
}
//LCOV_EXCL_STOP

int32_t KVAdapter::Delete(const std::string& key)
{
    DistributedKv::Status status;
    {
        std::lock_guard<ffrt::mutex> lock(kvAdapterMutex_);
        if (kvStorePtr_ == nullptr) {
            LOGE("kvStorePtr is nullptr!");
            return ERR_DM_POINT_NULL;
        }
        DistributedKv::Key kvKey(key);
        status = kvStorePtr_->Delete(kvKey);
    }
    if (status != DistributedKv::Status::SUCCESS) {
        LOGE("kv by key failed!");
        return ERR_DM_FAILED;
    }
    return DM_OK;
}

//LCOV_EXCL_START
int32_t KVAdapter::GetAllOstypeData(const std::string &key, std::vector<std::string> &values)
{
    if (key.empty()) {
        LOGE("key is empty");
        return ERR_DM_FAILED;
    }
    std::vector<DistributedKv::Entry> localEntries;
    {
        std::lock_guard<ffrt::mutex> lock(kvAdapterMutex_);
        CHECK_NULL_RETURN(kvStorePtr_, ERR_DM_POINT_NULL);
        if (kvStorePtr_->GetEntries(key, localEntries) != DistributedKv::Status::SUCCESS) {
            LOGE("Get entrys from DB failed.");
            return ERR_DM_FAILED;
        }
    }
    values.clear();
    for (const auto &entry : localEntries) {
        std::string entryValue = entry.value.ToString();
        JsonObject osTypeJson(entryValue);
        if (osTypeJson.IsDiscarded() || !IsInt32(osTypeJson, PEER_OSTYPE) || !IsInt64(osTypeJson, TIME_STAMP)) {
            LOGE("entry parse error.");
            ClearSensitiveString(entryValue);
            continue;
        }
        std::string entryKey = entry.key.ToString();
        if (entryKey.size() < DM_OSTYPE_PREFIX_LEN) {
            LOGE("entry value invalid.");
            ClearSensitiveString(entryValue);
            ClearSensitiveString(entryKey);
            continue;
        }
        JsonObject jsonObj;
        jsonObj[PEER_UDID] = entryKey.substr(DM_OSTYPE_PREFIX_LEN);
        jsonObj[PEER_OSTYPE] = osTypeJson[PEER_OSTYPE].Get<int32_t>();
        jsonObj[TIME_STAMP] = osTypeJson[TIME_STAMP].Get<int64_t>();
        values.push_back(jsonObj.Dump());
        ClearSensitiveString(entryValue);
        ClearSensitiveString(entryKey);
    }
    return DM_OK;
}

int32_t KVAdapter::GetOstypeCountByPrefix(const std::string &prefix, int32_t &count)
{
    LOGI("prefix %{public}s.", prefix.c_str());
    if (prefix.empty()) {
        LOGE("prefix is empty.");
        return ERR_DM_FAILED;
    }
    {
        std::lock_guard<ffrt::mutex> lock(kvAdapterMutex_);
        CHECK_NULL_RETURN(kvStorePtr_, ERR_DM_POINT_NULL);
        DataQuery prefixQuery;
        prefixQuery.KeyPrefix(prefix);
        if (kvStorePtr_->GetCount(prefixQuery, count) != DistributedKv::Status::SUCCESS) {
            LOGE("GetCount failed.");
            return ERR_DM_FAILED;
        }
    }
    return DM_OK;
}

int32_t KVAdapter::GetAllByPrefix(const std::string &prefix, std::map<std::string, std::string> &values)
{
    if (prefix.empty()) {
        LOGE("prefix is empty");
        return ERR_DM_FAILED;
    }
    std::vector<DistributedKv::Entry> localEntries;
    {
        std::lock_guard<ffrt::mutex> lock(kvAdapterMutex_);
        CHECK_NULL_RETURN(kvStorePtr_, ERR_DM_POINT_NULL);
        if (kvStorePtr_->GetEntries(prefix, localEntries) != DistributedKv::Status::SUCCESS) {
            LOGE("GetAllByPrefix entries from DB failed.");
            return ERR_DM_FAILED;
        }
    }
    for (const auto &entry : localEntries) {
        values[entry.key.ToString()] = entry.value.ToString();
    }
    localEntries.clear();
    return DM_OK;
}
//LCOV_EXCL_STOP

DM_EXPORT extern "C" IKVAdapter* CreateKVAdapter()
{
    return static_cast<IKVAdapter*>(new KVAdapter());
}

} // namespace DistributedHardware
} // namespace OHOS

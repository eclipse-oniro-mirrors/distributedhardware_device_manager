/*
 * Copyright (c) 2023-2025 Huawei Device Co., Ltd.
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
#ifndef OHOS_DM_DEVICEPROFILE_CONNECTOR_TYPES_REFACTOR_H
#define OHOS_DM_DEVICEPROFILE_CONNECTOR_TYPES_REFACTOR_H

#include <cstdint>
#include <cstddef>
#include <functional>
#include <string>
#include <unordered_set>
#include <vector>

#include "access_control_profile.h"
#include "dm_device_info.h"

enum AllowAuthType {
    ALLOW_AUTH_ONCE = 1,
    ALLOW_AUTH_ALWAYS = 2
};

DM_EXPORT extern const uint32_t INVALIED_TYPE;
DM_EXPORT extern const uint32_t APP_PEER_TO_PEER_TYPE;
DM_EXPORT extern const uint32_t APP_ACROSS_ACCOUNT_TYPE;
DM_EXPORT extern const uint32_t SHARE_TYPE;
DM_EXPORT extern const uint32_t DEVICE_PEER_TO_PEER_TYPE;
DM_EXPORT extern const uint32_t DEVICE_ACROSS_ACCOUNT_TYPE;
DM_EXPORT extern const uint32_t IDENTICAL_ACCOUNT_TYPE;
DM_EXPORT extern const uint32_t SERVICE_PEER_TO_PEER_TYPE;
DM_EXPORT extern const uint32_t SERVICE_ACROSS_ACCOUNT_TYPE;

DM_EXPORT extern const uint32_t DM_INVALIED_TYPE;
DM_EXPORT extern const uint32_t USER;
DM_EXPORT extern const uint32_t SERVICE;
DM_EXPORT extern const uint32_t APP;

extern const char* TAG_PEER_BUNDLE_NAME;
DM_EXPORT extern const char* TAG_PEER_TOKENID;

const uint32_t DM_IDENTICAL_ACCOUNT = 1;
const uint32_t DM_SHARE = 2;
const uint32_t DM_LNN = 3;
const uint32_t DM_POINT_TO_POINT = 256;
const uint32_t DM_ACROSS_ACCOUNT = 1282;
const int32_t DM_VERSION_INT_5_1_0 = 510;

enum ProfileState {
    INACTIVE = 0,
    ACTIVE = 1
};

typedef struct DmDiscoveryInfo {
    std::string pkgname;
    std::string localDeviceId;
    int32_t userId;
    std::string remoteDeviceIdHash;
} DmDiscoveryInfo;

typedef struct DmAclInfo {
    std::string sessionKey;
    int32_t bindType;
    int32_t state;
    std::string trustDeviceId;
    int32_t bindLevel;
    int32_t authenticationType;
    std::string deviceIdHash;
} DmAclInfo;

typedef struct DmAccesser {
    uint64_t requestTokenId;
    std::string requestBundleName;
    int32_t requestUserId;
    std::string requestAccountId;
    std::string requestDeviceId;
    int32_t requestTargetClass;
    std::string requestDeviceName;
} DmAccesser;

typedef struct DmAccessee {
    uint64_t trustTokenId;
    std::string trustBundleName;
    int32_t trustUserId;
    std::string trustAccountId;
    std::string trustDeviceId;
    int32_t trustTargetClass;
    std::string trustDeviceName;
} DmAccessee;

typedef struct DmAclIdParam {
    std::string udid;
    int32_t userId;
    int64_t accessControlId;
    int32_t skId;
    std::string credId;
    std::string pkgName;
    std::unordered_set<int64_t> tokenIds;
} DmAclIdParam;

typedef struct DmOfflineParam {
    uint32_t bindType;
    std::vector<OHOS::DistributedHardware::ProcessInfo> processVec;
    std::vector<std::string> credIdVec;
    std::vector<int32_t> skIdVec;
    int32_t leftAclNumber;
    int32_t peerUserId;
    bool hasLnnAcl = false;
    bool hasUserAcl = false;
    bool isNewVersion = true;
    int64_t accessControlId;
    // save the need unbind acl info
    std::vector<DmAclIdParam> needDelAclInfos;
    // save all the lnn acl between localdevid/localuserId -> remotedevid
    std::vector<DmAclIdParam> allLnnAclInfos;
    // save all the app or service acl between localdevid/localuserId -> remotedevid except the need del ones
    std::vector<DmAclIdParam> allLeftAppOrSvrAclInfos;
    // save all the user acl between localdevid/localuserId -> remotedevid
    std::vector<DmAclIdParam> allUserAclInfos;
} DmOfflineParam;
typedef struct DmLocalUserRemovedInfo {
    std::string localUdid = "";
    int32_t preUserId = 0;
    std::vector<std::string> peerUdids = {};
} DmLocalUserRemovedInfo;

typedef struct DmRemoteUserRemovedInfo {
    std::string peerUdid = "";
    int32_t peerUserId = 0;
    std::vector<int32_t> localUserIds = {};
} DmRemoteUserRemovedInfo;

typedef struct DmCacheOfflineInputParam {
    OHOS::DistributedDeviceProfile::AccessControlProfile profile;
    OHOS::DistributedHardware::DMAclQuadInfo info;
    std::string accountIdHash = "";
} DmCacheOfflineOutputParam;

struct AclHashItem {
    std::string version;
    std::vector<std::string> aclHashList;
};

struct AuthOnceAclInfo {
    std::string peerUdid;
    int32_t peerUserId = 0;
    int32_t localUserId = 0;
    bool operator==(const AuthOnceAclInfo &other) const
    {
        return peerUserId == other.peerUserId && localUserId == other.localUserId && peerUdid == other.peerUdid;
    }
};
struct AuthOnceAclInfoHash {
    std::size_t operator()(const AuthOnceAclInfo &info) const
    {
        std::size_t h1 = std::hash<std::string>{}(info.peerUdid);
        std::size_t h2 = std::hash<int32_t>{}(info.peerUserId);
        std::size_t h3 = std::hash<int32_t>{}(info.localUserId);
        constexpr std::size_t shift1 = 1;
        constexpr std::size_t shift2 = 2;
        return h1 ^ (h2 << shift1) ^ (h3 << shift2);
    }
};
#endif // OHOS_DM_DEVICEPROFILE_CONNECTOR_TYPES_REFACTOR_H

/*
 * Copyright (c) 2023-2026 Huawei Device Co., Ltd.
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

#include "dm_radar_helper_refactor.h"

#include <algorithm>
#include <cmath>
#include <sstream>
#include <iomanip>
#include <cJSON.h>
#include <errors.h>
#include "dm_constants.h"
#include "dm_log.h"
#include "parameter.h"
#include "accesstoken_kit.h"
#include "access_token.h"
#include "hap_token_info.h"
#include "ipc_skeleton.h"
#include "native_token_info.h"
#include "tokenid_kit.h"
using namespace OHOS::Security::AccessToken;
namespace OHOS {
namespace DistributedHardware {
const char* ORGPKGNAME = "deviceManager";
const char* SOFTBUSNAME = "dsoftbus";
const char* HICHAINNAME = "hichain";
constexpr int32_t INVALID_UDID_LENGTH = 10;
constexpr int32_t SUBSTR_UDID_LENGTH = 5;
constexpr int32_t DEFAULT_STAGE = 1;
constexpr const char* DM_DISCOVER_BEHAVIOR = "DM_DISCOVER_BEHAVIOR";
constexpr const char* DM_AUTHCATION_BEHAVIOR = "DM_AUTHCATION_BEHAVIOR";
DM_IMPLEMENT_SINGLE_INSTANCE(DmRadarHelper);

RadarParamBuilder &RadarParamBuilder::AddString(const char *name, const std::string &value)
{
    entries_.push_back({name, true, value, 0});
    return *this;
}

RadarParamBuilder &RadarParamBuilder::AddInt32(const char *name, int32_t value)
{
    entries_.push_back({name, false, "", value});
    return *this;
}

int32_t RadarParamBuilder::Write(const char *behavior)
{
    if (entries_.empty()) {
        return OH_HiSysEvent_Write(
            OHOS::HiviewDFX::HiSysEvent::Domain::DISTRIBUTED_DEVICE_MANAGER,
            behavior, HISYSEVENT_BEHAVIOR, nullptr, 0);
    }
    std::vector<HiSysEventParam> params;
    params.reserve(entries_.size());
    for (auto &entry : entries_) {
        HiSysEventParam p = {};
        p.name = entry.name;
        p.arraySize = 0;
        if (entry.isString) {
            p.t = HISYSEVENT_STRING;
            p.v.s = const_cast<char *>(entry.strValue.c_str());
        } else {
            p.t = HISYSEVENT_INT32;
            p.v.i32 = entry.intValue;
        }
        params.push_back(p);
    }
    return OH_HiSysEvent_Write(
        OHOS::HiviewDFX::HiSysEvent::Domain::DISTRIBUTED_DEVICE_MANAGER,
        behavior, HISYSEVENT_BEHAVIOR, params.data(), params.size());
}

void RadarParamBuilder::Reset()
{
    entries_.clear();
}

bool DmRadarHelper::WriteAndCheck(RadarParamBuilder &builder, const char *behavior)
{
    int32_t res = builder.Write(behavior);
    if (res != DM_OK) {
        LOGE("res:%{public}d", res);
        return false;
    }
    return true;
}

int32_t DmRadarHelper::ReportDiscoverRegCallbackStageIdle(struct RadarInfo &info)
{
    RadarParamBuilder b;
    b.AddString("ORG_PKG", ORGPKGNAME)
     .AddString("HOST_PKG", info.hostName)
     .AddString("FUNC", info.funcName)
     .AddInt32("API_TYPE", GetApiType())
     .AddInt32("BIZ_SCENE", static_cast<int32_t>(DiscoverScene::DM_DISCOVER))
     .AddInt32("BIZ_STAGE", static_cast<int32_t>(DisCoverStage::DISCOVER_REGISTER_CALLBACK))
     .AddInt32("STAGE_RES", info.stageRes)
     .AddInt32("BIZ_STATE", info.bizState)
     .AddString("TO_CALL_PKG", info.toCallPkg)
     .AddInt32("COMM_SERV", info.commServ);
    return b.Write(DM_DISCOVER_BEHAVIOR);
}

bool DmRadarHelper::ReportDiscoverRegCallback(struct RadarInfo &info)
{
    RadarParamBuilder b;
    b.AddString("ORG_PKG", ORGPKGNAME)
     .AddString("HOST_PKG", info.hostName)
     .AddString("FUNC", info.funcName)
     .AddInt32("API_TYPE", GetApiType())
     .AddInt32("BIZ_SCENE", static_cast<int32_t>(DiscoverScene::DM_DISCOVER))
     .AddInt32("BIZ_STAGE", static_cast<int32_t>(DisCoverStage::DISCOVER_REGISTER_CALLBACK))
     .AddInt32("STAGE_RES", info.stageRes)
     .AddInt32("BIZ_STATE", info.bizState)
     .AddString("TO_CALL_PKG", info.toCallPkg)
     .AddInt32("COMM_SERV", info.commServ);
    if (info.stageRes == static_cast<int32_t>(StageRes::STAGE_IDLE)) {
        return ReportDiscoverRegCallbackStageIdle(info) == DM_OK;
    }
    b.AddInt32("ERROR_CODE", info.errCode);
    return WriteAndCheck(b, DM_DISCOVER_BEHAVIOR);
}

int32_t DmRadarHelper::ReportDiscoverResCallbackStageSucc(struct RadarInfo &info)
{
    RadarParamBuilder b;
    b.AddString("ORG_PKG", ORGPKGNAME)
     .AddString("HOST_PKG", SOFTBUSNAME)
     .AddString("FUNC", info.funcName)
     .AddInt32("API_TYPE", GetApiType())
     .AddInt32("BIZ_SCENE", static_cast<int32_t>(DiscoverScene::DM_DISCOVER))
     .AddInt32("BIZ_STAGE", static_cast<int32_t>(DisCoverStage::DISCOVER_REGISTER_CALLBACK))
     .AddInt32("STAGE_RES", static_cast<int32_t>(StageRes::STAGE_SUCC))
     .AddInt32("BIZ_STATE", static_cast<int32_t>(BizState::BIZ_STATE_END))
     .AddString("PEER_UDID", GetAnonyUdid(info.peerUdid))
     .AddString("LOCAL_UDID", GetAnonyLocalUdid())
     .AddInt32("COMM_SERV", static_cast<int32_t>(CommServ::USE_SOFTBUS))
     .AddString("PEER_NET_ID", GetAnonyUdid(info.peerNetId));
    return b.Write(DM_DISCOVER_BEHAVIOR);
}

bool DmRadarHelper::ReportDiscoverResCallback(struct RadarInfo &info)
{
    int32_t res = DM_OK;
    if (info.stageRes == static_cast<int32_t>(StageRes::STAGE_SUCC)) {
        res = ReportDiscoverResCallbackStageSucc(info);
    } else {
        RadarParamBuilder b;
        b.AddString("ORG_PKG", ORGPKGNAME)
         .AddString("HOST_PKG", SOFTBUSNAME)
         .AddString("FUNC", info.funcName)
         .AddInt32("API_TYPE", GetApiType())
         .AddInt32("BIZ_SCENE", static_cast<int32_t>(DiscoverScene::DM_DISCOVER))
         .AddInt32("BIZ_STAGE", static_cast<int32_t>(DisCoverStage::DISCOVER_REGISTER_CALLBACK))
         .AddInt32("STAGE_RES", static_cast<int32_t>(StageRes::STAGE_FAIL))
         .AddInt32("BIZ_STATE", static_cast<int32_t>(BizState::BIZ_STATE_END))
         .AddString("PEER_UDID", GetAnonyUdid(info.peerUdid))
         .AddString("LOCAL_UDID", GetAnonyLocalUdid())
         .AddInt32("COMM_SERV", static_cast<int32_t>(CommServ::USE_SOFTBUS))
         .AddString("PEER_NET_ID", GetAnonyUdid(info.peerNetId))
         .AddInt32("ERROR_CODE", info.errCode);
        res = b.Write(DM_DISCOVER_BEHAVIOR);
    }
    if (res != DM_OK) {
        LOGE("res:%{public}d", res);
        return false;
    }
    return true;
}

int32_t DmRadarHelper::ReportDiscoverUserResStageCancel(struct RadarInfo &info)
{
    RadarParamBuilder b;
    b.AddString("ORG_PKG", ORGPKGNAME)
     .AddString("HOST_PKG", info.hostName)
     .AddString("FUNC", info.funcName)
     .AddInt32("API_TYPE", GetApiType())
     .AddInt32("BIZ_SCENE", static_cast<int32_t>(DiscoverScene::DM_DISCOVER))
     .AddInt32("BIZ_STAGE", static_cast<int32_t>(DisCoverStage::DISCOVER_USER_DEAL_RES))
     .AddInt32("STAGE_RES", info.stageRes)
     .AddInt32("BIZ_STATE", static_cast<int32_t>(BizState::BIZ_STATE_END))
     .AddInt32("COMM_SERV", static_cast<int32_t>(CommServ::USE_SOFTBUS));
    return b.Write(DM_DISCOVER_BEHAVIOR);
}

int32_t DmRadarHelper::ReportDiscoverUserResStageSucc(struct RadarInfo &info)
{
    RadarParamBuilder b;
    b.AddString("ORG_PKG", ORGPKGNAME)
     .AddString("HOST_PKG", info.hostName)
     .AddString("FUNC", info.funcName)
     .AddInt32("API_TYPE", GetApiType())
     .AddInt32("BIZ_SCENE", static_cast<int32_t>(DiscoverScene::DM_DISCOVER))
     .AddInt32("BIZ_STAGE", static_cast<int32_t>(DisCoverStage::DISCOVER_USER_DEAL_RES))
     .AddInt32("STAGE_RES", info.stageRes)
     .AddInt32("BIZ_STATE", static_cast<int32_t>(BizState::BIZ_STATE_END))
     .AddInt32("COMM_SERV", static_cast<int32_t>(CommServ::USE_SOFTBUS));
    return b.Write(DM_DISCOVER_BEHAVIOR);
}

int32_t DmRadarHelper::ReportDiscoverUserResStageOther(struct RadarInfo &info)
{
    RadarParamBuilder b;
    b.AddString("ORG_PKG", ORGPKGNAME)
     .AddString("HOST_PKG", info.hostName)
     .AddString("FUNC", info.funcName)
     .AddInt32("API_TYPE", GetApiType())
     .AddInt32("BIZ_SCENE", static_cast<int32_t>(DiscoverScene::DM_DISCOVER))
     .AddInt32("BIZ_STAGE", static_cast<int32_t>(DisCoverStage::DISCOVER_USER_DEAL_RES))
     .AddInt32("STAGE_RES", info.stageRes)
     .AddInt32("BIZ_STATE", static_cast<int32_t>(BizState::BIZ_STATE_END))
     .AddInt32("COMM_SERV", static_cast<int32_t>(CommServ::USE_SOFTBUS))
     .AddInt32("ERROR_CODE", info.errCode);
    return b.Write(DM_DISCOVER_BEHAVIOR);
}

bool DmRadarHelper::ReportDiscoverUserRes(struct RadarInfo info)
{
    int32_t res = DM_OK;
    if (info.stageRes == static_cast<int32_t>(StageRes::STAGE_CANCEL)) {
        res = ReportDiscoverUserResStageCancel(info);
    } else if (info.stageRes == static_cast<int32_t>(StageRes::STAGE_SUCC)) {
        res = ReportDiscoverUserResStageSucc(info);
    } else {
        res = ReportDiscoverUserResStageOther(info);
    }
    if (res != DM_OK) {
        LOGE("res:%{public}d", res);
        return false;
    }
    return true;
}

bool DmRadarHelper::ReportAuthStart(const std::string &peerUdid, const std::string &pkgName)
{
    RadarParamBuilder b;
    b.AddString("ORG_PKG", ORGPKGNAME)
     .AddString("FUNC", "AuthenticateDevice")
     .AddString("HOST_PKG", pkgName)
     .AddInt32("API_TYPE", GetApiType())
     .AddInt32("BIZ_SCENE", static_cast<int32_t>(AuthScene::DM_AUTHCATION))
     .AddInt32("BIZ_STAGE", static_cast<int32_t>(AuthStage::AUTH_START))
     .AddInt32("STAGE_RES", static_cast<int32_t>(StageRes::STAGE_SUCC))
     .AddInt32("BIZ_STATE", static_cast<int32_t>(BizState::BIZ_STATE_START))
     .AddInt32("IS_TRUST", static_cast<int32_t>(TrustStatus::NOT_TRUST))
     .AddString("PEER_UDID", GetAnonyUdid(peerUdid))
     .AddString("LOCAL_UDID", GetAnonyLocalUdid());
    return WriteAndCheck(b, DM_AUTHCATION_BEHAVIOR);
}

int32_t DmRadarHelper::ReportAuthOpenSessionStageIdle(struct RadarInfo &info)
{
    RadarParamBuilder b;
    b.AddString("ORG_PKG", ORGPKGNAME)
     .AddString("FUNC", info.funcName)
     .AddInt32("BIZ_SCENE", static_cast<int32_t>(AuthScene::DM_AUTHCATION))
     .AddInt32("BIZ_STAGE", static_cast<int32_t>(AuthStage::AUTH_OPEN_SESSION))
     .AddInt32("BIZ_STATE", info.bizState)
     .AddInt32("STAGE_RES", info.stageRes)
     .AddString("PEER_UDID", GetAnonyUdid(info.peerUdid))
     .AddString("LOCAL_UDID", GetAnonyLocalUdid())
     .AddInt32("CH_ID", info.channelId)
     .AddInt32("IS_TRUST", static_cast<int32_t>(TrustStatus::NOT_TRUST))
     .AddInt32("COMM_SERV", info.commServ)
     .AddString("LOCAL_SESS_NAME", info.localSessName)
     .AddString("PEER_SESS_NAME", info.peerSessName);
    return b.Write(DM_AUTHCATION_BEHAVIOR);
}

bool DmRadarHelper::ReportAuthOpenSession(struct RadarInfo &info)
{
    int32_t res = DM_OK;
    if (info.stageRes == static_cast<int32_t>(StageRes::STAGE_IDLE)) {
        res = ReportAuthOpenSessionStageIdle(info);
    } else {
        RadarParamBuilder b;
        b.AddString("ORG_PKG", ORGPKGNAME)
         .AddString("FUNC", info.funcName)
         .AddInt32("BIZ_SCENE", static_cast<int32_t>(AuthScene::DM_AUTHCATION))
         .AddInt32("BIZ_STAGE", static_cast<int32_t>(AuthStage::AUTH_OPEN_SESSION))
         .AddInt32("BIZ_STATE", info.bizState)
         .AddInt32("STAGE_RES", info.stageRes)
         .AddString("PEER_UDID", GetAnonyUdid(info.peerUdid))
         .AddString("LOCAL_UDID", GetAnonyLocalUdid())
         .AddInt32("CH_ID", info.channelId)
         .AddInt32("IS_TRUST", static_cast<int32_t>(TrustStatus::NOT_TRUST))
         .AddInt32("COMM_SERV", info.commServ)
         .AddString("LOCAL_SESS_NAME", info.localSessName)
         .AddString("PEER_SESS_NAME", info.peerSessName)
         .AddInt32("ERROR_CODE", info.errCode);
        res = b.Write(DM_AUTHCATION_BEHAVIOR);
    }
    if (res != DM_OK) {
        LOGE("res:%{public}d", res);
        return false;
    }
    return true;
}

bool DmRadarHelper::ReportAuthSessionOpenCb(struct RadarInfo &info)
{
    RadarParamBuilder b;
    b.AddString("ORG_PKG", ORGPKGNAME)
     .AddString("FUNC", info.funcName)
     .AddInt32("BIZ_SCENE", static_cast<int32_t>(AuthScene::DM_AUTHCATION))
     .AddInt32("BIZ_STAGE", static_cast<int32_t>(AuthStage::AUTH_OPEN_SESSION))
     .AddInt32("STAGE_RES", info.stageRes)
     .AddString("PEER_UDID", GetAnonyUdid(info.peerUdid))
     .AddString("LOCAL_UDID", GetAnonyLocalUdid())
     .AddInt32("CH_ID", info.channelId);
    return WriteAndCheck(b, DM_AUTHCATION_BEHAVIOR);
}

bool DmRadarHelper::ReportAuthSendRequest(struct RadarInfo &info)
{
    RadarParamBuilder b;
    b.AddString("ORG_PKG", ORGPKGNAME)
     .AddString("FUNC", info.funcName)
     .AddInt32("BIZ_SCENE", static_cast<int32_t>(AuthScene::DM_AUTHCATION))
     .AddInt32("BIZ_STAGE", static_cast<int32_t>(AuthStage::AUTH_SEND_REQUEST))
     .AddInt32("BIZ_STATE", info.bizState)
     .AddInt32("STAGE_RES", static_cast<int32_t>(StageRes::STAGE_SUCC))
     .AddString("TO_CALL_PKG", info.funcName)
     .AddString("LOCAL_SESS_NAME", DM_SESSION_NAME)
     .AddInt32("IS_TRUST", static_cast<int32_t>(TrustStatus::NOT_TRUST))
     .AddInt32("COMM_SERV", info.commServ);
    int32_t res = b.Write(DM_AUTHCATION_BEHAVIOR);
    if (res != DM_OK) {
        LOGE("ReportAuthSessionOpenCb error, res:%{public}d", res);
        return false;
    }
    return true;
}

bool DmRadarHelper::ReportAuthPullAuthBox(struct RadarInfo &info)
{
    RadarParamBuilder b;
    b.AddString("ORG_PKG", ORGPKGNAME)
     .AddString("FUNC", info.funcName)
     .AddInt32("BIZ_SCENE", static_cast<int32_t>(AuthScene::DM_AUTHCATION))
     .AddInt32("BIZ_STAGE", static_cast<int32_t>(AuthStage::AUTH_PULL_AUTH_BOX))
     .AddInt32("STAGE_RES", info.stageRes);
    return WriteAndCheck(b, DM_AUTHCATION_BEHAVIOR);
}

bool DmRadarHelper::ReportAuthConfirmBox(struct RadarInfo &info)
{
    RadarParamBuilder b;
    b.AddString("ORG_PKG", ORGPKGNAME)
     .AddString("FUNC", info.funcName)
     .AddInt32("BIZ_SCENE", static_cast<int32_t>(AuthScene::DM_AUTHCATION))
     .AddInt32("BIZ_STAGE", static_cast<int32_t>(AuthStage::AUTH_PULL_AUTH_BOX))
     .AddInt32("STAGE_RES", info.stageRes)
     .AddInt32("BIZ_STATE", info.bizState);
    if (info.stageRes != static_cast<int32_t>(StageRes::STAGE_SUCC)) {
        b.AddInt32("ERROR_CODE", info.errCode);
    }
    return WriteAndCheck(b, DM_AUTHCATION_BEHAVIOR);
}

int32_t DmRadarHelper::ReportAuthCreateGroupStageIdle(struct RadarInfo &info)
{
    RadarParamBuilder b;
    b.AddString("ORG_PKG", ORGPKGNAME)
     .AddString("FUNC", info.funcName)
     .AddInt32("BIZ_SCENE", static_cast<int32_t>(AuthScene::DM_AUTHCATION))
     .AddInt32("BIZ_STAGE", static_cast<int32_t>(AuthStage::AUTH_CREATE_HICHAIN_GROUP))
     .AddInt32("STAGE_RES", info.stageRes)
     .AddInt32("BIZ_STATE", info.bizState)
     .AddString("TO_CALL_PKG", info.toCallPkg)
     .AddString("LOCAL_UDID", GetAnonyLocalUdid());
    return b.Write(DM_AUTHCATION_BEHAVIOR);
}

bool DmRadarHelper::ReportAuthCreateGroup(struct RadarInfo &info)
{
    int32_t res = DM_OK;
    if (info.stageRes == static_cast<int32_t>(StageRes::STAGE_IDLE)) {
        res = ReportAuthCreateGroupStageIdle(info);
    } else {
        RadarParamBuilder b;
        b.AddString("ORG_PKG", ORGPKGNAME)
         .AddString("FUNC", info.funcName)
         .AddInt32("BIZ_SCENE", static_cast<int32_t>(AuthScene::DM_AUTHCATION))
         .AddInt32("BIZ_STAGE", static_cast<int32_t>(AuthStage::AUTH_CREATE_HICHAIN_GROUP))
         .AddInt32("STAGE_RES", info.stageRes)
         .AddInt32("BIZ_STATE", info.bizState)
         .AddString("TO_CALL_PKG", info.toCallPkg)
         .AddString("LOCAL_UDID", GetAnonyLocalUdid())
         .AddInt32("ERROR_CODE", info.errCode);
        res = b.Write(DM_AUTHCATION_BEHAVIOR);
    }
    if (res != DM_OK) {
        LOGE("res:%{public}d", res);
        return false;
    }
    return true;
}

bool DmRadarHelper::ReportAuthCreateGroupCb(std::string funcName, int32_t stageRes)
{
    RadarParamBuilder b;
    b.AddString("ORG_PKG", ORGPKGNAME)
     .AddString("FUNC", funcName)
     .AddInt32("BIZ_SCENE", static_cast<int32_t>(AuthScene::DM_AUTHCATION))
     .AddInt32("BIZ_STAGE", static_cast<int32_t>(AuthStage::AUTH_CREATE_HICHAIN_GROUP))
     .AddInt32("STAGE_RES", stageRes)
     .AddString("HOST_PKG", HICHAINNAME)
     .AddInt32("BIZ_STATE", static_cast<int32_t>(BizState::BIZ_STATE_END));
    if (stageRes != static_cast<int32_t>(StageRes::STAGE_SUCC)) {
        b.AddInt32("ERROR_CODE", GetErrCode(ERR_DM_CREATE_GROUP_FAILED));
    }
    return WriteAndCheck(b, DM_AUTHCATION_BEHAVIOR);
}

bool DmRadarHelper::ReportAuthPullPinBox(struct RadarInfo &info)
{
    RadarParamBuilder b;
    b.AddString("ORG_PKG", ORGPKGNAME)
     .AddString("FUNC", info.funcName)
     .AddInt32("BIZ_SCENE", static_cast<int32_t>(AuthScene::DM_AUTHCATION))
     .AddInt32("BIZ_STAGE", static_cast<int32_t>(AuthStage::AUTH_PULL_PIN_BOX_START))
     .AddInt32("STAGE_RES", info.stageRes);
    return WriteAndCheck(b, DM_AUTHCATION_BEHAVIOR);
}

bool DmRadarHelper::ReportAuthInputPinBox(struct RadarInfo &info)
{
    RadarParamBuilder b;
    b.AddString("ORG_PKG", ORGPKGNAME)
     .AddString("FUNC", info.funcName)
     .AddInt32("BIZ_SCENE", static_cast<int32_t>(AuthScene::DM_AUTHCATION))
     .AddInt32("BIZ_STAGE", static_cast<int32_t>(AuthStage::AUTH_PULL_PIN_INPUT_BOX_END))
     .AddInt32("STAGE_RES", info.stageRes)
     .AddInt32("BIZ_STATE", info.bizState);
    if (info.stageRes != static_cast<int32_t>(StageRes::STAGE_SUCC)) {
        b.AddInt32("ERROR_CODE", info.errCode);
    }
    return WriteAndCheck(b, DM_AUTHCATION_BEHAVIOR);
}

int32_t DmRadarHelper::ReportAuthAddGroupStageIdle(struct RadarInfo &info)
{
    RadarParamBuilder b;
    b.AddString("ORG_PKG", ORGPKGNAME)
     .AddString("FUNC", info.funcName)
     .AddInt32("BIZ_SCENE", static_cast<int32_t>(AuthScene::DM_AUTHCATION))
     .AddInt32("BIZ_STAGE", static_cast<int32_t>(AuthStage::AUTH_ADD_HICHAIN_GROUP))
     .AddInt32("STAGE_RES", info.stageRes)
     .AddString("LOCAL_UDID", GetAnonyLocalUdid())
     .AddString("PEER_UDID", GetAnonyUdid(info.peerUdid))
     .AddString("TO_CALL_PKG", HICHAINNAME)
     .AddInt32("BIZ_STATE", static_cast<int32_t>(BizState::BIZ_STATE_END));
    return b.Write(DM_AUTHCATION_BEHAVIOR);
}

bool DmRadarHelper::ReportAuthAddGroup(struct RadarInfo &info)
{
    int32_t res = DM_OK;
    if (info.stageRes == static_cast<int32_t>(StageRes::STAGE_IDLE)) {
        res = ReportAuthAddGroupStageIdle(info);
    } else {
        RadarParamBuilder b;
        b.AddString("ORG_PKG", ORGPKGNAME)
         .AddString("FUNC", info.funcName)
         .AddInt32("BIZ_SCENE", static_cast<int32_t>(AuthScene::DM_AUTHCATION))
         .AddInt32("BIZ_STAGE", static_cast<int32_t>(AuthStage::AUTH_ADD_HICHAIN_GROUP))
         .AddInt32("STAGE_RES", info.stageRes)
         .AddString("LOCAL_UDID", GetAnonyLocalUdid())
         .AddString("PEER_UDID", GetAnonyUdid(info.peerUdid))
         .AddString("TO_CALL_PKG", HICHAINNAME)
         .AddInt32("BIZ_STATE", static_cast<int32_t>(BizState::BIZ_STATE_END))
         .AddInt32("ERROR_CODE", info.errCode);
        res = b.Write(DM_AUTHCATION_BEHAVIOR);
    }
    if (res != DM_OK) {
        LOGE("res:%{public}d", res);
        return false;
    }
    return true;
}

bool DmRadarHelper::ReportAuthAddGroupCb(std::string funcName, int32_t stageRes)
{
    RadarParamBuilder b;
    b.AddString("ORG_PKG", ORGPKGNAME)
     .AddString("FUNC", funcName)
     .AddInt32("BIZ_SCENE", static_cast<int32_t>(AuthScene::DM_AUTHCATION))
     .AddInt32("BIZ_STAGE", static_cast<int32_t>(AuthStage::AUTH_ADD_HICHAIN_GROUP))
     .AddInt32("STAGE_RES", stageRes)
     .AddString("HOST_PKG", HICHAINNAME)
     .AddInt32("BIZ_STATE", static_cast<int32_t>(BizState::BIZ_STATE_END));
    if (stageRes != static_cast<int32_t>(StageRes::STAGE_SUCC)) {
        b.AddInt32("ERROR_CODE", GetErrCode(ERR_DM_ADD_GROUP_FAILED));
    }
    return WriteAndCheck(b, DM_AUTHCATION_BEHAVIOR);
}

bool DmRadarHelper::ReportNetworkOnline(struct RadarInfo &info)
{
    RadarParamBuilder b;
    b.AddString("ORG_PKG", ORGPKGNAME)
     .AddString("FUNC", info.funcName)
     .AddInt32("BIZ_SCENE", static_cast<int32_t>(AuthScene::DM_NETWORK))
     .AddInt32("BIZ_STAGE", static_cast<int32_t>(NetworkStage::NETWORK_ONLINE))
     .AddInt32("STAGE_RES", info.stageRes)
     .AddInt32("BIZ_STATE", info.bizState)
     .AddString("LOCAL_UDID", GetAnonyLocalUdid())
     .AddString("PEER_UDID", GetAnonyUdid(info.peerUdid))
     .AddString("PEER_NET_ID", GetAnonyUdid(info.peerNetId))
     .AddInt32("IS_TRUST", info.isTrust);
    return WriteAndCheck(b, DM_AUTHCATION_BEHAVIOR);
}

bool DmRadarHelper::ReportNetworkOffline(struct RadarInfo &info)
{
    RadarParamBuilder b;
    b.AddString("ORG_PKG", ORGPKGNAME)
     .AddString("FUNC", info.funcName)
     .AddInt32("BIZ_SCENE", static_cast<int32_t>(AuthScene::DM_NETWORK))
     .AddInt32("BIZ_STAGE", static_cast<int32_t>(NetworkStage::NETWORK_OFFLINE))
     .AddInt32("STAGE_RES", info.stageRes)
     .AddInt32("BIZ_STATE", info.bizState)
     .AddString("LOCAL_UDID", GetAnonyLocalUdid())
     .AddString("PEER_UDID", GetAnonyUdid(info.peerUdid))
     .AddString("PEER_NET_ID", GetAnonyUdid(info.peerNetId));
    return WriteAndCheck(b, DM_AUTHCATION_BEHAVIOR);
}

bool DmRadarHelper::ReportDeleteTrustRelation(struct RadarInfo &info)
{
    RadarParamBuilder b;
    b.AddString("ORG_PKG", ORGPKGNAME)
     .AddString("HOST_PKG", info.hostName)
     .AddString("FUNC", info.funcName)
     .AddInt32("API_TYPE", GetApiType())
     .AddInt32("BIZ_SCENE", static_cast<int32_t>(AuthScene::DM_DELET_TRUST_RELATION))
     .AddInt32("BIZ_STAGE", static_cast<int32_t>(DeleteTrust::DELETE_TRUST))
     .AddInt32("STAGE_RES", static_cast<int32_t>(StageRes::STAGE_SUCC))
     .AddInt32("BIZ_STATE", static_cast<int32_t>(BizState::BIZ_STATE_END))
     .AddString("LOCAL_UDID", GetAnonyLocalUdid())
     .AddString("PEER_UDID", GetAnonyUdid(info.peerUdid))
     .AddString("PEER_NET_ID", GetAnonyUdid(info.peerNetId))
     .AddString("TO_CALL_PKG", info.toCallPkg);
    return WriteAndCheck(b, DM_AUTHCATION_BEHAVIOR);
}

int32_t DmRadarHelper::ReportCreatePinHolderStageSucc(std::string hostName,
    int32_t channelId, std::string peerUdid, int32_t errCode, int32_t stageRes)
{
    RadarParamBuilder b;
    b.AddString("ORG_PKG", ORGPKGNAME)
     .AddString("HOST_PKG", hostName)
     .AddString("FUNC", "CreatePinHolder")
     .AddInt32("API_TYPE", GetApiType())
     .AddInt32("BIZ_SCENE", static_cast<int32_t>(AuthScene::DM_PIN_HOLDER))
     .AddInt32("BIZ_STAGE", static_cast<int32_t>(PinHolderStage::CREATE_PIN_HOLDER))
     .AddInt32("STAGE_RES", static_cast<int32_t>(StageRes::STAGE_SUCC))
     .AddInt32("BIZ_STATE", static_cast<int32_t>(BizState::BIZ_STATE_START))
     .AddInt32("CH_ID", channelId)
     .AddString("LOCAL_UDID", GetAnonyLocalUdid())
     .AddString("PEER_UDID", GetAnonyUdid(peerUdid))
     .AddString("TO_CALL_PKG", SOFTBUSNAME);
    return b.Write(DM_AUTHCATION_BEHAVIOR);
}

void DmRadarHelper::ReportCreatePinHolder(std::string hostName,
    int32_t channelId, std::string peerUdid, int32_t errCode, int32_t stageRes)
{
    int32_t res = DM_OK;
    if (stageRes == static_cast<int32_t>(StageRes::STAGE_SUCC)) {
        res = ReportCreatePinHolderStageSucc(hostName, channelId, peerUdid, errCode, stageRes);
        if (res != DM_OK) {
            LOGE("ReportDeleteTrustRelation error, res:%{public}d", res);
            return;
        }
        return;
    }
    RadarParamBuilder b;
    b.AddString("ORG_PKG", ORGPKGNAME)
     .AddString("HOST_PKG", hostName)
     .AddString("FUNC", "CreatePinHolder")
     .AddInt32("API_TYPE", GetApiType())
     .AddInt32("BIZ_SCENE", static_cast<int32_t>(AuthScene::DM_PIN_HOLDER))
     .AddInt32("BIZ_STAGE", static_cast<int32_t>(PinHolderStage::CREATE_PIN_HOLDER))
     .AddInt32("STAGE_RES", static_cast<int32_t>(StageRes::STAGE_FAIL))
     .AddInt32("BIZ_STATE", static_cast<int32_t>(BizState::BIZ_STATE_END))
     .AddInt32("CH_ID", channelId)
     .AddString("LOCAL_UDID", GetAnonyLocalUdid())
     .AddString("PEER_UDID", GetAnonyUdid(peerUdid))
     .AddString("TO_CALL_PKG", SOFTBUSNAME)
     .AddInt32("ERROR_CODE", errCode);
    res = b.Write(DM_AUTHCATION_BEHAVIOR);
    if (res != DM_OK) {
        LOGE("ReportDeleteTrustRelation error, res:%{public}d", res);
        return;
    }
}

int32_t DmRadarHelper::ReportDestroyPinHolderStageSucc(std::string hostName,
    std::string peerUdid, int32_t errCode, int32_t stageRes)
{
    RadarParamBuilder b;
    b.AddString("ORG_PKG", ORGPKGNAME)
     .AddString("HOST_PKG", hostName)
     .AddString("FUNC", "DestroyPinHolder")
     .AddInt32("API_TYPE", GetApiType())
     .AddInt32("BIZ_SCENE", static_cast<int32_t>(AuthScene::DM_PIN_HOLDER))
     .AddInt32("BIZ_STAGE", static_cast<int32_t>(PinHolderStage::DESTROY_PIN_HOLDER))
     .AddInt32("STAGE_RES", static_cast<int32_t>(StageRes::STAGE_SUCC))
     .AddInt32("BIZ_STATE", static_cast<int32_t>(BizState::BIZ_STATE_END))
     .AddString("LOCAL_UDID", GetAnonyLocalUdid())
     .AddString("PEER_UDID", GetAnonyUdid(peerUdid))
     .AddString("TO_CALL_PKG", SOFTBUSNAME);
    return b.Write(DM_AUTHCATION_BEHAVIOR);
}

void DmRadarHelper::ReportDestroyPinHolder(std::string hostName,
    std::string peerUdid, int32_t errCode, int32_t stageRes)
{
    int32_t res = DM_OK;
    if (stageRes == static_cast<int32_t>(StageRes::STAGE_SUCC)) {
        res = ReportDestroyPinHolderStageSucc(hostName, peerUdid, errCode, stageRes);
        if (res != DM_OK) {
            LOGE("ReportDeleteTrustRelation error, res:%{public}d", res);
            return;
        }
        return;
    }
    RadarParamBuilder b;
    b.AddString("ORG_PKG", ORGPKGNAME)
     .AddString("HOST_PKG", hostName)
     .AddString("FUNC", "DestroyPinHolder")
     .AddInt32("API_TYPE", GetApiType())
     .AddInt32("BIZ_SCENE", static_cast<int32_t>(AuthScene::DM_PIN_HOLDER))
     .AddInt32("BIZ_STAGE", static_cast<int32_t>(PinHolderStage::DESTROY_PIN_HOLDER))
     .AddInt32("STAGE_RES", static_cast<int32_t>(StageRes::STAGE_FAIL))
     .AddInt32("BIZ_STATE", static_cast<int32_t>(BizState::BIZ_STATE_END))
     .AddString("LOCAL_UDID", GetAnonyLocalUdid())
     .AddString("PEER_UDID", GetAnonyUdid(peerUdid))
     .AddString("TO_CALL_PKG", SOFTBUSNAME)
     .AddInt32("ERROR_CODE", errCode);
    res = b.Write(DM_AUTHCATION_BEHAVIOR);
    if (res != DM_OK) {
        LOGE("ReportDeleteTrustRelation error, res:%{public}d", res);
        return;
    }
}

int32_t DmRadarHelper::ReportSendOrReceiveHolderMsgStageOther(int32_t bizStage,
    std::string funcName, std::string peerUdid)
{
    RadarParamBuilder b;
    b.AddString("ORG_PKG", ORGPKGNAME)
     .AddString("FUNC", funcName)
     .AddInt32("BIZ_SCENE", static_cast<int32_t>(AuthScene::DM_PIN_HOLDER))
     .AddInt32("BIZ_STAGE", bizStage)
     .AddInt32("STAGE_RES", static_cast<int32_t>(StageRes::STAGE_SUCC))
     .AddString("LOCAL_UDID", GetAnonyLocalUdid())
     .AddString("PEER_UDID", GetAnonyUdid(peerUdid))
     .AddString("TO_CALL_PKG", SOFTBUSNAME);
    return b.Write(DM_AUTHCATION_BEHAVIOR);
}

void DmRadarHelper::ReportSendOrReceiveHolderMsg(int32_t bizStage, std::string funcName, std::string peerUdid)
{
    int32_t res = DM_OK;
    if (bizStage == static_cast<int32_t>(PinHolderStage::RECEIVE_DESTROY_PIN_HOLDER_MSG)) {
        RadarParamBuilder b;
        b.AddString("ORG_PKG", ORGPKGNAME)
         .AddString("FUNC", funcName)
         .AddInt32("BIZ_SCENE", static_cast<int32_t>(AuthScene::DM_PIN_HOLDER))
         .AddInt32("BIZ_STAGE", bizStage)
         .AddInt32("STAGE_RES", static_cast<int32_t>(StageRes::STAGE_SUCC))
         .AddInt32("BIZ_STATE", static_cast<int32_t>(BizState::BIZ_STATE_END))
         .AddString("LOCAL_UDID", GetAnonyLocalUdid())
         .AddString("PEER_UDID", GetAnonyUdid(peerUdid))
         .AddString("TO_CALL_PKG", SOFTBUSNAME);
        res = b.Write(DM_AUTHCATION_BEHAVIOR);
        if (res != DM_OK) {
            LOGE("res:%{public}d", res);
            return;
        }
        return;
    }
    res = ReportSendOrReceiveHolderMsgStageOther(bizStage, funcName, peerUdid);
    if (res != DM_OK) {
        LOGE("res:%{public}d", res);
        return;
    }
}

int32_t DmRadarHelper::ReportGetTrustDeviceListResultFailed(std::string hostName,
    std::string funcName, std::vector<DmDeviceInfo> &deviceInfoList,
    int32_t errCode, std::string localUdid, std::string discoverDevList)
{
    RadarParamBuilder b;
    b.AddString("ORG_PKG", ORGPKGNAME)
     .AddString("HOST_PKG", hostName)
     .AddString("FUNC", funcName)
     .AddInt32("API_TYPE", GetApiType())
     .AddInt32("BIZ_SCENE", static_cast<int32_t>(DiscoverScene::DM_GET_TRUST_DEVICE_LIST))
     .AddInt32("BIZ_STAGE", static_cast<int32_t>(GetTrustDeviceList::GET_TRUST_DEVICE_LIST))
     .AddInt32("STAGE_RES", static_cast<int32_t>(StageRes::STAGE_FAIL))
     .AddInt32("BIZ_STATE", static_cast<int32_t>(BizState::BIZ_STATE_END))
     .AddString("LOCAL_UDID", GetAnonyUdid(localUdid))
     .AddString("DISCOVERY_DEVICE_LIST", discoverDevList)
     .AddInt32("ERROR_CODE", GetErrCode(errCode));
    return b.Write(DM_AUTHCATION_BEHAVIOR);
}

void DmRadarHelper::ReportGetTrustDeviceList(std::string hostName,
    std::string funcName, std::vector<DmDeviceInfo> &deviceInfoList, int32_t errCode, std::string localUdid)
{
    int32_t res = DM_OK;
    std::string discoverDevList = GetDeviceInfoList(deviceInfoList);
    if (errCode == DM_OK) {
        int32_t deviceCount = static_cast<int32_t>(deviceInfoList.size());
        static std::string TrustCallerName = "";
        if (deviceCount > 0 && TrustCallerName != hostName) {
            TrustCallerName = hostName;
            RadarParamBuilder b;
            b.AddString("ORG_PKG", ORGPKGNAME)
             .AddString("HOST_PKG", hostName)
             .AddString("FUNC", funcName)
             .AddInt32("API_TYPE", GetApiType())
             .AddInt32("BIZ_SCENE", static_cast<int32_t>(DiscoverScene::DM_GET_TRUST_DEVICE_LIST))
             .AddInt32("BIZ_STAGE", static_cast<int32_t>(GetTrustDeviceList::GET_TRUST_DEVICE_LIST))
             .AddInt32("STAGE_RES", static_cast<int32_t>(StageRes::STAGE_SUCC))
             .AddInt32("BIZ_STATE", static_cast<int32_t>(BizState::BIZ_STATE_END))
             .AddString("LOCAL_UDID", GetAnonyUdid(localUdid))
             .AddString("DISCOVERY_DEVICE_LIST", discoverDevList);
            res = b.Write(DM_AUTHCATION_BEHAVIOR);
        }
    } else {
        res = ReportGetTrustDeviceListResultFailed(hostName, funcName,
            deviceInfoList, errCode, localUdid, discoverDevList);
    }
    if (res != DM_OK) {
        LOGE("res:%{public}d", res);
        return;
    }
}

int32_t DmRadarHelper::ReportDmBehaviorResultSucc(std::string hostName, std::string funcName,
    int32_t errCode, std::string localUdid)
{
    RadarParamBuilder b;
    b.AddString("ORG_PKG", ORGPKGNAME)
     .AddString("HOST_PKG", hostName)
     .AddString("FUNC", funcName)
     .AddInt32("API_TYPE", GetApiType())
     .AddInt32("BIZ_SCENE", static_cast<int32_t>(DiscoverScene::DM_BEHAVIOR))
     .AddInt32("BIZ_STAGE", DEFAULT_STAGE)
     .AddInt32("STAGE_RES", static_cast<int32_t>(StageRes::STAGE_SUCC))
     .AddInt32("BIZ_STATE", static_cast<int32_t>(BizState::BIZ_STATE_END))
     .AddString("LOCAL_UDID", GetAnonyUdid(localUdid));
    return b.Write(DM_AUTHCATION_BEHAVIOR);
}

void DmRadarHelper::ReportDmBehavior(std::string hostName, std::string funcName, int32_t errCode,
    std::string localUdid)
{
    int32_t res = DM_OK;
    if (errCode == DM_OK) {
        res = ReportDmBehaviorResultSucc(hostName, funcName, errCode, localUdid);
    } else {
        RadarParamBuilder b;
        b.AddString("ORG_PKG", ORGPKGNAME)
         .AddString("HOST_PKG", hostName)
         .AddString("FUNC", funcName)
         .AddInt32("API_TYPE", GetApiType())
         .AddInt32("BIZ_SCENE", static_cast<int32_t>(DiscoverScene::DM_BEHAVIOR))
         .AddInt32("BIZ_STAGE", DEFAULT_STAGE)
         .AddInt32("STAGE_RES", static_cast<int32_t>(StageRes::STAGE_FAIL))
         .AddInt32("BIZ_STATE", static_cast<int32_t>(BizState::BIZ_STATE_END))
         .AddString("LOCAL_UDID", GetAnonyUdid(localUdid))
         .AddInt32("ERROR_CODE", GetErrCode(errCode));
        res = b.Write(DM_AUTHCATION_BEHAVIOR);
    }
    if (res != DM_OK) {
        LOGE("res:%{public}d", res);
        return;
    }
}

int32_t DmRadarHelper::ReportGetLocalDevInfoResultSucc(std::string hostName,
    std::string funcName, DmDeviceInfo &info, int32_t errCode, std::string localUdid)
{
    RadarParamBuilder b;
    b.AddString("ORG_PKG", ORGPKGNAME)
     .AddString("HOST_PKG", hostName)
     .AddString("FUNC", funcName)
     .AddInt32("API_TYPE", GetApiType())
     .AddInt32("BIZ_SCENE", static_cast<int32_t>(DiscoverScene::DM_GET_LOCAL_DEVICE_INFO))
     .AddInt32("BIZ_STAGE", DEFAULT_STAGE)
     .AddInt32("STAGE_RES", static_cast<int32_t>(StageRes::STAGE_SUCC))
     .AddInt32("BIZ_STATE", static_cast<int32_t>(BizState::BIZ_STATE_END))
     .AddString("DEV_TYPE", ConvertHexToString(info.deviceTypeId))
     .AddString("LOCAL_UDID", GetAnonyUdid(localUdid))
     .AddString("LOCAL_NET_ID", GetAnonyUdid(info.networkId));
    return b.Write(DM_AUTHCATION_BEHAVIOR);
}

void DmRadarHelper::ReportGetLocalDevInfo(std::string hostName,
    std::string funcName, DmDeviceInfo &info, int32_t errCode, std::string localUdid)
{
    int32_t res = DM_OK;
    bool compare = false;
    {
        std::lock_guard<std::mutex> autoLock(lock_);
        if (localCallerName_ != hostName) {
            compare = true;
            localCallerName_ = hostName;
        }
    }
    if (compare) {
        if (errCode == DM_OK) {
            res = ReportGetLocalDevInfoResultSucc(hostName, funcName, info, errCode, localUdid);
        } else {
            RadarParamBuilder b;
            b.AddString("ORG_PKG", ORGPKGNAME)
             .AddString("HOST_PKG", hostName)
             .AddString("FUNC", funcName)
             .AddInt32("API_TYPE", GetApiType())
             .AddInt32("BIZ_SCENE", static_cast<int32_t>(DiscoverScene::DM_GET_LOCAL_DEVICE_INFO))
             .AddInt32("BIZ_STAGE", DEFAULT_STAGE)
             .AddInt32("STAGE_RES", static_cast<int32_t>(StageRes::STAGE_FAIL))
             .AddInt32("BIZ_STATE", static_cast<int32_t>(BizState::BIZ_STATE_END))
             .AddString("DEV_TYPE", ConvertHexToString(info.deviceTypeId))
             .AddString("LOCAL_UDID", GetAnonyUdid(localUdid))
             .AddString("LOCAL_NET_ID", GetAnonyUdid(info.networkId))
             .AddInt32("ERROR_CODE", GetErrCode(errCode));
            res = b.Write(DM_AUTHCATION_BEHAVIOR);
        }
    }
    if (res != DM_OK) {
        LOGE("res:%{public}d", res);
        return;
    }
}

int32_t DmRadarHelper::ReportGetDeviceInfoResultSucc(std::string hostName,
    std::string funcName, DmDeviceInfo &info, int32_t errCode, std::string localUdid)
{
    RadarParamBuilder b;
    b.AddString("ORG_PKG", ORGPKGNAME)
     .AddString("HOST_PKG", hostName)
     .AddString("FUNC", funcName)
     .AddInt32("API_TYPE", GetApiType())
     .AddInt32("BIZ_SCENE", static_cast<int32_t>(DiscoverScene::DM_GET_DEVICE_INFO))
     .AddInt32("BIZ_STAGE", DEFAULT_STAGE)
     .AddInt32("STAGE_RES", static_cast<int32_t>(StageRes::STAGE_SUCC))
     .AddInt32("BIZ_STATE", static_cast<int32_t>(BizState::BIZ_STATE_END))
     .AddString("LOCAL_UDID", GetAnonyUdid(localUdid))
     .AddString("DEV_TYPE", ConvertHexToString(info.deviceTypeId))
     .AddString("PEER_UDID", GetAnonyUdid(info.deviceId))
     .AddString("PEER_NET_ID", GetAnonyUdid(info.networkId));
    return b.Write(DM_AUTHCATION_BEHAVIOR);
}

void DmRadarHelper::ReportGetDeviceInfo(std::string hostName,
    std::string funcName, DmDeviceInfo &info, int32_t errCode, std::string localUdid)
{
    int32_t res = DM_OK;
    static std::string callerName = "";
    if (callerName != hostName) {
        callerName = hostName;
        if (errCode == DM_OK) {
            res = ReportGetDeviceInfoResultSucc(hostName, funcName, info, errCode, localUdid);
        } else {
            RadarParamBuilder b;
            b.AddString("ORG_PKG", ORGPKGNAME)
             .AddString("HOST_PKG", hostName)
             .AddString("FUNC", funcName)
             .AddInt32("API_TYPE", GetApiType())
             .AddInt32("BIZ_SCENE", static_cast<int32_t>(DiscoverScene::DM_GET_DEVICE_INFO))
             .AddInt32("BIZ_STAGE", DEFAULT_STAGE)
             .AddInt32("STAGE_RES", static_cast<int32_t>(StageRes::STAGE_FAIL))
             .AddInt32("BIZ_STATE", static_cast<int32_t>(BizState::BIZ_STATE_END))
             .AddString("LOCAL_UDID", GetAnonyUdid(localUdid))
             .AddString("DEV_TYPE", ConvertHexToString(info.deviceTypeId))
             .AddString("PEER_UDID", GetAnonyUdid(info.deviceId))
             .AddString("PEER_NET_ID", GetAnonyUdid(info.networkId))
             .AddInt32("ERROR_CODE", GetErrCode(errCode));
            res = b.Write(DM_AUTHCATION_BEHAVIOR);
        }
    }
    if (res != DM_OK) {
        LOGE("res:%{public}d", res);
        return;
    }
}

std::string DmRadarHelper::ConvertHexToString(uint16_t hex)
{
    std::stringstream str;
    int32_t with = 3;
    str << std::hex << std::setw(with) << std::setfill('0') << hex;
    std::string hexStr = str.str();
    transform(hexStr.begin(), hexStr.end(), hexStr.begin(), ::toupper);
    return hexStr;
}

std::string DmRadarHelper::GetDeviceInfoList(std::vector<DmDeviceInfo> &deviceInfoList)
{
    cJSON *deviceInfoJson = cJSON_CreateArray();
    if (deviceInfoJson == nullptr) {
        LOGE("deviceInfoJson is nullptr.");
        return "";
    }
    for (size_t i = 0; i < deviceInfoList.size(); i++) {
        cJSON *object = cJSON_CreateObject();
        if (object == nullptr) {
            LOGE("object is nullptr.");
            cJSON_Delete(deviceInfoJson);
            return "";
        }
        std::string devType = ConvertHexToString(deviceInfoList[i].deviceTypeId);
        cJSON_AddStringToObject(object, "PEER_DEV_TYPE", devType.c_str());
        cJSON_AddItemToArray(deviceInfoJson, object);
    }
    char *deviceInfoStr = cJSON_PrintUnformatted(deviceInfoJson);
    if (deviceInfoStr == nullptr) {
        LOGE("deviceInfoStr is nullptr.");
        cJSON_Delete(deviceInfoJson);
        return "";
    }
    std::string devInfoStr = std::string(deviceInfoStr);
    cJSON_Delete(deviceInfoJson);
    cJSON_free(deviceInfoStr);
    return devInfoStr;
}

std::string DmRadarHelper::GetAnonyUdid(std::string udid)
{
    if (udid.empty() || udid.length() < INVALID_UDID_LENGTH) {
        return "unknown";
    }
    return udid.substr(0, SUBSTR_UDID_LENGTH) + "**" + udid.substr(udid.length() - SUBSTR_UDID_LENGTH);
}

std::string DmRadarHelper::GetAnonyLocalUdid()
{
    char localDeviceId[DEVICE_UUID_LENGTH] = {0};
    GetDevUdid(localDeviceId, DEVICE_UUID_LENGTH);
    return GetAnonyUdid(std::string(localDeviceId));
}

int32_t DmRadarHelper::GetErrCode(int32_t errCode)
{
    auto flag = MAP_ERROR_CODE.find(errCode);
    if (flag == MAP_ERROR_CODE.end()) {
        return errCode;
    }
    return flag->second;
}

int32_t DmRadarHelper::GetApiType()
{
    AccessTokenID tokenCaller = IPCSkeleton::GetCallingTokenID();
    if (tokenCaller == 0) {
        LOGE("GetCallingTokenID error.");
        return static_cast<int32_t>(ApiType::API_UNKNOW);
    }
    ATokenTypeEnum tokenTypeFlag = AccessTokenKit::GetTokenTypeFlag(tokenCaller);
    if (tokenTypeFlag == ATokenTypeEnum::TOKEN_HAP) {
        return static_cast<int32_t>(ApiType::API_JS);
    } else if (tokenTypeFlag == ATokenTypeEnum::TOKEN_NATIVE) {
        return static_cast<int32_t>(ApiType::API_NATIVE);
    }
    return static_cast<int32_t>(ApiType::API_UNKNOW);
}

IDmRadarHelper *CreateDmRadarInstance()
{
    return &DmRadarHelper::GetInstance();
}
} // namespace DistributedHardware
} // namespace OHOS

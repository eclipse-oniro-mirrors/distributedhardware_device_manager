/*
 * Copyright (c) 2022 Huawei Device Co., Ltd.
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

#ifndef OHOS_DM_ANONYMOUS_REFACTOR_H
#define OHOS_DM_ANONYMOUS_REFACTOR_H

#include <map>
#include <string>
#include <vector>

#include "dm_device_info.h"
#include "json_object.h"

namespace OHOS {
namespace DistributedHardware {
extern const char* PRINT_LIST_SPLIT;
extern const int32_t LIST_SPLIT_LEN;

DM_EXPORT std::string GetAnonyString(const std::string &value);
std::string GetAnonyStringList(const std::vector<std::string> &values);
std::string GetAnonyInt32(const int32_t value);
std::string GetAnonyInt64(const int64_t value);
std::string GetAnonyUint64(const uint64_t value);
std::string GetAnonyInt32List(const std::vector<int32_t> &values);
bool IsNumberString(const std::string &inputString);
bool IsString(const JsonItemObject &jsonObj, const std::string &key);
bool IsStringSilent(const JsonItemObject &jsonObj, const std::string &key);
DM_EXPORT bool IsUint16(const JsonItemObject &jsonObj, const std::string &key);
bool IsInt32(const JsonItemObject &jsonObj, const std::string &key);
bool IsUint32(const JsonItemObject &jsonObj, const std::string &key);
bool IsInt64(const JsonItemObject &jsonObj, const std::string &key);
bool IsUint64(const JsonItemObject &jsonObj, const std::string &key);
bool IsArray(const JsonItemObject &jsonObj, const std::string &key);
bool IsBool(const JsonItemObject &jsonObj, const std::string &key);
std::string ConvertMapToJsonString(const std::map<std::string, std::string> &paramMap);
void ParseMapFromJsonString(const std::string &jsonStr, std::map<std::string, std::string> &paramMap);
bool IsInvalidPeerTargetId(const PeerTargetId &targetId);
std::string ConvertCharArray2String(const char *srcData, uint32_t srcLen);
void VersionSplitToInt(const std::string &str, const char split, std::vector<int32_t> &numVec);
bool CompareVecNum(const std::vector<int32_t> &srcVecNum, const std::vector<int32_t> &sinkVecNum);
int32_t StringToInt(const std::string &str, int32_t base);
int64_t StringToInt64(const std::string &str, int32_t base);
bool CompareVersion(const std::string &remoteVersion, const std::string &oldVersion);
bool GetVersionNumber(const std::string dmVersion, int32_t &versionNum);
std::string ComposeStr(const std::string &pkgName, uint16_t subscribeId);
std::string ComposeStr(const std::string &pkgName, int32_t id);
std::string ComposeStr(const std::string &pkgName, uint32_t id);
std::string GetCallerPkgName(const std::string &pkgName);
uint16_t GetSubscribeId(const std::string &pkgName);
// The two helpers below keep the templates in this header within the inline function size limit.
DM_EXPORT std::string GetAnonyNumberString(const std::string &number);
DM_EXPORT std::string JoinStringList(const std::vector<std::string> &items);

template <class T>
std::string GetAnonyInteger(const T value)
{
    return GetAnonyNumberString(std::to_string(value));
}

template <class T>
std::string GetAnonyIntegerList(const std::vector<T> &values)
{
    std::vector<std::string> items;
    for (auto const &v : values) {
        items.push_back(GetAnonyInteger(v));
    }
    return JoinStringList(items);
}

template <class T>
std::string GetIntegerList(const std::vector<T> &values)
{
    std::vector<std::string> items;
    for (auto const &v : values) {
        items.push_back(std::to_string(v));
    }
    return JoinStringList(items);
}

bool IsIdLengthValid(const std::string &inputID);
bool IsMessageLengthValid(const std::string &inputMessage);
bool IsValueExist(const std::multimap<std::string, int32_t> unorderedmap, const std::string &udid, int32_t userId);
bool IsDmCommonNotifyEventValid(DmCommonNotifyEvent dmCommonNotifyEvent);
std::string GetSubStr(const std::string &rawStr, const std::string &separator, int32_t index);
bool IsJsonValIntegerString(const JsonItemObject &jsonObj, const std::string &key);
std::string GetAnonyJsonString(const std::string &value);
int64_t GetCurrentTimestamp();
int32_t ConvertStrToInt(const std::string &inputStr);
bool CheckDisplayIdAndServiceCode(const std::map<std::string, std::string> &paramMap);
bool CheckDisplayIdAndServiceCode(const JsonItemObject &jsonObject);
bool CheckBindParam(const std::map<std::string, std::string> &paramMap, std::string &deviceId);
} // namespace DistributedHardware
} // namespace OHOS
#endif // OHOS_DM_ANONYMOUS_REFACTOR_H

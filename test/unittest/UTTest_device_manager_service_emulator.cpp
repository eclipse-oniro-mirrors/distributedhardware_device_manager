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

#include <gtest/gtest.h>
#include <map>
#include <string>

#include "device_manager_service.h"
#include "dm_constants.h"
#include "dm_device_info.h"
#include "dm_publish_info.h"
#include "dm_single_instance.h"

namespace OHOS {
namespace DistributedHardware {

DM_IMPLEMENT_SINGLE_INSTANCE(DeviceManagerService);

namespace {
const std::string PKG_NAME = "com.ohos.emulator.ut";
const std::string DEVICE_ID = "emulator_ut_device_id";
const std::string UDID_HASH = "emulator_ut_udid_hash";
const std::string EXTRA_JSON = "{}";
} // namespace

class DeviceManagerServiceEmulatorTest : public testing::Test {
public:
    static void SetUpTestCase() {}
    static void TearDownTestCase() {}
    void SetUp() override {}
    void TearDown() override {}
};

/**
 * @tc.name: Discovering_001
 * @tc.desc: In emulator-form build, discovering and discovery listener APIs return
 *           ERR_DM_EMULATOR_MODE_NOT_SUPPORT without executing business logic
 * @tc.type: FUNC
 * @tc.require: issue#2752
 */
HWTEST_F(DeviceManagerServiceEmulatorTest, Discovering_001, testing::ext::TestSize.Level1)
{
    std::map<std::string, std::string> discoverParam;
    std::map<std::string, std::string> filterOptions;
    int32_t ret = DeviceManagerService::GetInstance().StartDiscovering(PKG_NAME, discoverParam, filterOptions);
    EXPECT_EQ(ret, ERR_DM_EMULATOR_MODE_NOT_SUPPORT);
    ret = DeviceManagerService::GetInstance().StopDiscovering(PKG_NAME, discoverParam);
    EXPECT_EQ(ret, ERR_DM_EMULATOR_MODE_NOT_SUPPORT);
    ret = DeviceManagerService::GetInstance().EnableDiscoveryListener(PKG_NAME, discoverParam, filterOptions);
    EXPECT_EQ(ret, ERR_DM_EMULATOR_MODE_NOT_SUPPORT);
    ret = DeviceManagerService::GetInstance().DisableDiscoveryListener(PKG_NAME, discoverParam);
    EXPECT_EQ(ret, ERR_DM_EMULATOR_MODE_NOT_SUPPORT);
}

/**
 * @tc.name: Authenticate_001
 * @tc.desc: In emulator-form build, authenticate APIs return ERR_DM_EMULATOR_MODE_NOT_SUPPORT
 *           without executing business logic
 * @tc.type: FUNC
 * @tc.require: issue#2752
 */
HWTEST_F(DeviceManagerServiceEmulatorTest, Authenticate_001, testing::ext::TestSize.Level1)
{
    int32_t authType = 1;
    int32_t ret = DeviceManagerService::GetInstance().AuthenticateDevice(PKG_NAME, authType, DEVICE_ID,
        EXTRA_JSON);
    EXPECT_EQ(ret, ERR_DM_EMULATOR_MODE_NOT_SUPPORT);
    ret = DeviceManagerService::GetInstance().UnAuthenticateDevice(PKG_NAME, DEVICE_ID);
    EXPECT_EQ(ret, ERR_DM_EMULATOR_MODE_NOT_SUPPORT);
    ret = DeviceManagerService::GetInstance().StopAuthenticateDevice(PKG_NAME);
    EXPECT_EQ(ret, ERR_DM_EMULATOR_MODE_NOT_SUPPORT);
}

/**
 * @tc.name: PublishDiscovery_001
 * @tc.desc: In emulator-form build, publish discovery APIs return ERR_DM_EMULATOR_MODE_NOT_SUPPORT
 *           without executing business logic
 * @tc.type: FUNC
 * @tc.require: issue#2752
 */
HWTEST_F(DeviceManagerServiceEmulatorTest, PublishDiscovery_001, testing::ext::TestSize.Level1)
{
    DmPublishInfo publishInfo = {};
    publishInfo.publishId = 1;
    int32_t ret = DeviceManagerService::GetInstance().PublishDeviceDiscovery(PKG_NAME, publishInfo);
    EXPECT_EQ(ret, ERR_DM_EMULATOR_MODE_NOT_SUPPORT);
    ret = DeviceManagerService::GetInstance().UnPublishDeviceDiscovery(PKG_NAME, publishInfo.publishId);
    EXPECT_EQ(ret, ERR_DM_EMULATOR_MODE_NOT_SUPPORT);
}

/**
 * @tc.name: BindTarget_001
 * @tc.desc: In emulator-form build, bind target APIs return ERR_DM_EMULATOR_MODE_NOT_SUPPORT
 *           without executing business logic
 * @tc.type: FUNC
 * @tc.require: issue#2752
 */
HWTEST_F(DeviceManagerServiceEmulatorTest, BindTarget_001, testing::ext::TestSize.Level1)
{
    PeerTargetId targetId;
    std::map<std::string, std::string> bindParam;
    int32_t ret = DeviceManagerService::GetInstance().BindTarget(PKG_NAME, targetId, bindParam);
    EXPECT_EQ(ret, ERR_DM_EMULATOR_MODE_NOT_SUPPORT);
    ret = DeviceManagerService::GetInstance().UnbindTarget(PKG_NAME, targetId, bindParam);
    EXPECT_EQ(ret, ERR_DM_EMULATOR_MODE_NOT_SUPPORT);
    ret = DeviceManagerService::GetInstance().BindServiceTarget(PKG_NAME, targetId, bindParam);
    EXPECT_EQ(ret, ERR_DM_EMULATOR_MODE_NOT_SUPPORT);
}

/**
 * @tc.name: BindDevice_001
 * @tc.desc: In emulator-form build, bind device and unbind APIs (including the IPC entry
 *           UnBindDeviceParseExtra) return ERR_DM_EMULATOR_MODE_NOT_SUPPORT
 * @tc.type: FUNC
 * @tc.require: issue#2752
 */
HWTEST_F(DeviceManagerServiceEmulatorTest, BindDevice_001, testing::ext::TestSize.Level1)
{
    int32_t authType = 1;
    std::string bindParam = EXTRA_JSON;
    int32_t ret = DeviceManagerService::GetInstance().BindDevice(PKG_NAME, authType, DEVICE_ID, bindParam);
    EXPECT_EQ(ret, ERR_DM_EMULATOR_MODE_NOT_SUPPORT);
    ret = DeviceManagerService::GetInstance().UnBindDevice(PKG_NAME, UDID_HASH);
    EXPECT_EQ(ret, ERR_DM_EMULATOR_MODE_NOT_SUPPORT);
    ret = DeviceManagerService::GetInstance().UnBindDeviceParseExtra(PKG_NAME, UDID_HASH, EXTRA_JSON);
    EXPECT_EQ(ret, ERR_DM_EMULATOR_MODE_NOT_SUPPORT);
}

/**
 * @tc.name: ServiceDiscovery_001
 * @tc.desc: In emulator-form build, service publish and discovery APIs return
 *           ERR_DM_EMULATOR_MODE_NOT_SUPPORT without executing business logic
 * @tc.type: FUNC
 * @tc.require: issue#2752
 */
HWTEST_F(DeviceManagerServiceEmulatorTest, ServiceDiscovery_001, testing::ext::TestSize.Level1)
{
    int64_t serviceId = 1;
    DmPublishServiceParam publishServiceParam = {};
    DmDiscoveryServiceParam discoveryServiceParam = {};
    int32_t ret = DeviceManagerService::GetInstance().StartPublishService(PKG_NAME, serviceId,
        publishServiceParam);
    EXPECT_EQ(ret, ERR_DM_EMULATOR_MODE_NOT_SUPPORT);
    ret = DeviceManagerService::GetInstance().StopPublishService(PKG_NAME, serviceId);
    EXPECT_EQ(ret, ERR_DM_EMULATOR_MODE_NOT_SUPPORT);
    ret = DeviceManagerService::GetInstance().StartDiscoveryService(PKG_NAME, discoveryServiceParam);
    EXPECT_EQ(ret, ERR_DM_EMULATOR_MODE_NOT_SUPPORT);
    ret = DeviceManagerService::GetInstance().StopDiscoveryService(PKG_NAME, discoveryServiceParam);
    EXPECT_EQ(ret, ERR_DM_EMULATOR_MODE_NOT_SUPPORT);
}

/**
 * @tc.name: GuardPrecedence_001
 * @tc.desc: In emulator-form build, the guard fires before parameter and permission checks,
 *           so invalid parameters still return ERR_DM_EMULATOR_MODE_NOT_SUPPORT
 * @tc.type: FUNC
 * @tc.require: issue#2752
 */
HWTEST_F(DeviceManagerServiceEmulatorTest, GuardPrecedence_001, testing::ext::TestSize.Level1)
{
    std::string emptyPkgName;
    std::map<std::string, std::string> emptyParam;
    int32_t ret = DeviceManagerService::GetInstance().StartAdvertising(emptyPkgName, emptyParam);
    EXPECT_EQ(ret, ERR_DM_EMULATOR_MODE_NOT_SUPPORT);
    ret = DeviceManagerService::GetInstance().BindDevice(emptyPkgName, 1, DEVICE_ID, "");
    EXPECT_EQ(ret, ERR_DM_EMULATOR_MODE_NOT_SUPPORT);
    ret = DeviceManagerService::GetInstance().BindTarget(emptyPkgName, PeerTargetId(), emptyParam);
    EXPECT_EQ(ret, ERR_DM_EMULATOR_MODE_NOT_SUPPORT);
}
} // namespace DistributedHardware
} // namespace OHOS

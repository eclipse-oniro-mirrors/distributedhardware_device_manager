/*
 * Copyright (C) 2026 Huawei Device Co., Ltd.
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

#include <gtest/gtest.h>
#include <gmock/gmock.h>
#include <memory>
#include <string>
#include <vector>

#include "dm_credential_manager.h"
#include "dm_constants.h"
#include "dm_log.h"
#include "hichain_connector_mock.h"
#include "idevice_manager_service_listener.h"
#include "json_object.h"
#include "multiple_user_connector.h"

using ::testing::_;
using ::testing::DoAll;
using ::testing::Return;
using ::testing::SetArgReferee;
using ::testing::NiceMock;

namespace OHOS {
namespace DistributedHardware {

/* ── Mock listener ──────────────────────────────────────────────── */
class MockCredentialListener : public IDeviceManagerServiceListener {
public:
    MOCK_METHOD(void, OnCredentialResult, (const ProcessInfo &processInfo, int32_t action,
        const std::string &resultInfo), (override));
    MOCK_METHOD(void, OnCredentialAuthStatus, (const ProcessInfo &processInfo,
        const std::string &deviceList, uint16_t deviceTypeId, int32_t errcode), (override));
    /* remaining pure-virtuals – no-ops */
    MOCK_METHOD(void, OnDeviceOnline, (const std::string &pkgName, const DmDeviceInfo &info), (override));
    MOCK_METHOD(void, OnDeviceOffline, (const std::string &pkgName, const DmDeviceInfo &info), (override));
    MOCK_METHOD(void, OnDeviceChanged, (const std::string &pkgName, const DmDeviceInfo &info), (override));
    MOCK_METHOD(void, OnDeviceReady, (const std::string &pkgName, const DmDeviceInfo &info), (override));
    MOCK_METHOD(void, OnDeviceFound, (const std::string &pkgName, uint16_t subscribeId,
        const DmDeviceInfo &info), (override));
    MOCK_METHOD(void, OnDiscoverFailed, (const std::string &pkgName, int32_t subscribeId,
        int32_t failedReason), (override));
    MOCK_METHOD(void, OnPublishResult, (const std::string &pkgName, int32_t publishId,
        int32_t publishResult), (override));
    MOCK_METHOD(void, OnUiCall, (const std::string &pkgName, int32_t funcCode,
        const std::string &param), (override));
    MOCK_METHOD(void, OnDeviceTrustChange, (const std::string &pkgName, const std::string &udid,
        const std::string &uuid, int32_t trustDeviceId, DmAuthForm authForm, int32_t bindType,
        int32_t status), (override));
    MOCK_METHOD(void, OnPublishAdapterResult, (const std::string &pkgName, int32_t publishId,
        int32_t publishResult), (override));
    MOCK_METHOD(void, OnRegisterUiCall, (const std::string &pkgName, int32_t funcCode,
        const std::string &param), (override));
};

/* ── Test fixture ───────────────────────────────────────────────── */
class DmCredentialManagerImplTest : public testing::Test {
protected:
    static void SetUpTestCase() {}
    static void TearDownTestCase() {}

    void SetUp() override
    {
        hiChainConnector_ = std::make_shared<NiceMock<DmHiChainConnectorMock>>();
        listener_ = std::make_shared<NiceMock<MockCredentialListener>>();
        DmHiChainConnector::dmHiChainConnector = hiChainConnector_;
        credMgr_ = std::make_shared<DmCredentialManager>(hiChainConnector_, listener_);
    }

    void TearDown() override
    {
        DmHiChainConnector::dmHiChainConnector = nullptr;
        credMgr_.reset();
        listener_.reset();
        hiChainConnector_.reset();
    }

    std::shared_ptr<NiceMock<DmHiChainConnectorMock>> hiChainConnector_;
    std::shared_ptr<NiceMock<MockCredentialListener>> listener_;
    std::shared_ptr<DmCredentialManager> credMgr_;

    /* Helper: register a pkgName so Import/Delete are allowed */
    void RegisterPkg(const std::string &pkgName)
    {
        EXPECT_CALL(*hiChainConnector_, RegisterHiChainGroupCallback(_)).WillOnce(Return(DM_OK));
        credMgr_->RegisterCredentialCallback(pkgName);
    }
};

/* ================================================================== */
/*  Constructor / Destructor                                           */
/* ================================================================== */

HWTEST_F(DmCredentialManagerImplTest, Constructor_001, testing::ext::TestSize.Level0)
{
    auto mgr = std::make_shared<DmCredentialManager>(hiChainConnector_, listener_);
    ASSERT_NE(mgr, nullptr);
}

HWTEST_F(DmCredentialManagerImplTest, Constructor_NullConnector_001, testing::ext::TestSize.Level0)
{
    auto mgr = std::make_shared<DmCredentialManager>(nullptr, listener_);
    ASSERT_NE(mgr, nullptr);
}

HWTEST_F(DmCredentialManagerImplTest, Destructor_001, testing::ext::TestSize.Level0)
{
    {
        auto mgr = std::make_shared<DmCredentialManager>(hiChainConnector_, listener_);
    }
    SUCCEED();
}

/* ================================================================== */
/*  RegisterCredentialCallback                                         */
/* ================================================================== */

HWTEST_F(DmCredentialManagerImplTest, RegisterCredentialCallback_001, testing::ext::TestSize.Level0)
{
    std::string pkgName = "com.test.app";
    EXPECT_CALL(*hiChainConnector_, RegisterHiChainGroupCallback(_)).WillOnce(Return(DM_OK));
    int32_t ret = credMgr_->RegisterCredentialCallback(pkgName);
    EXPECT_EQ(ret, DM_OK);
}

HWTEST_F(DmCredentialManagerImplTest, RegisterCredentialCallback_EmptyPkg_001, testing::ext::TestSize.Level0)
{
    int32_t ret = credMgr_->RegisterCredentialCallback("");
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

HWTEST_F(DmCredentialManagerImplTest, RegisterCredentialCallback_Twice_001, testing::ext::TestSize.Level0)
{
    EXPECT_CALL(*hiChainConnector_, RegisterHiChainGroupCallback(_)).Times(2).WillRepeatedly(Return(DM_OK));
    EXPECT_EQ(credMgr_->RegisterCredentialCallback("com.app1"), DM_OK);
    EXPECT_EQ(credMgr_->RegisterCredentialCallback("com.app2"), DM_OK);
}

/* ================================================================== */
/*  UnRegisterCredentialCallback                                       */
/* ================================================================== */

HWTEST_F(DmCredentialManagerImplTest, UnRegisterCredentialCallback_001, testing::ext::TestSize.Level0)
{
    RegisterPkg("com.test.app");
    EXPECT_CALL(*hiChainConnector_, UnRegisterHiChainGroupCallback()).WillOnce(Return(DM_OK));
    int32_t ret = credMgr_->UnRegisterCredentialCallback("com.test.app");
    EXPECT_EQ(ret, DM_OK);
}

HWTEST_F(DmCredentialManagerImplTest, UnRegisterCredentialCallback_EmptyPkg_001, testing::ext::TestSize.Level0)
{
    EXPECT_EQ(credMgr_->UnRegisterCredentialCallback(""), ERR_DM_FAILED);
}

HWTEST_F(DmCredentialManagerImplTest, UnRegisterCredentialCallback_NotRegistered_001, testing::ext::TestSize.Level0)
{
    EXPECT_CALL(*hiChainConnector_, UnRegisterHiChainGroupCallback()).WillOnce(Return(DM_OK));
    int32_t ret = credMgr_->UnRegisterCredentialCallback("com.unknown");
    EXPECT_EQ(ret, DM_OK);
}

/* ================================================================== */
/*  RequestCredential                                                  */
/* ================================================================== */

HWTEST_F(DmCredentialManagerImplTest, RequestCredential_001, testing::ext::TestSize.Level0)
{
    std::string reqJson = R"({"userId":"100","version":"1.0"})";
    std::string returnJson;
    EXPECT_CALL(*hiChainConnector_, getRegisterInfo(_, _))
        .WillOnce(DoAll(SetArgReferee<1>(R"({"key":"value"})"), Return(DM_OK)));
    int32_t ret = credMgr_->RequestCredential(reqJson, returnJson);
    EXPECT_EQ(ret, DM_OK);
    EXPECT_FALSE(returnJson.empty());
}

HWTEST_F(DmCredentialManagerImplTest, RequestCredential_InvalidJson_001, testing::ext::TestSize.Level0)
{
    std::string returnJson;
    int32_t ret = credMgr_->RequestCredential("not_a_json", returnJson);
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

HWTEST_F(DmCredentialManagerImplTest, RequestCredential_MissingUserId_001, testing::ext::TestSize.Level0)
{
    std::string reqJson = R"({"version":"1.0"})";
    std::string returnJson;
    int32_t ret = credMgr_->RequestCredential(reqJson, returnJson);
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

HWTEST_F(DmCredentialManagerImplTest, RequestCredential_MissingVersion_001, testing::ext::TestSize.Level0)
{
    std::string reqJson = R"({"userId":"100"})";
    std::string returnJson;
    int32_t ret = credMgr_->RequestCredential(reqJson, returnJson);
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

HWTEST_F(DmCredentialManagerImplTest, RequestCredential_NullConnector_001, testing::ext::TestSize.Level0)
{
    auto mgr = std::make_shared<DmCredentialManager>(nullptr, listener_);
    std::string returnJson;
    int32_t ret = mgr->RequestCredential(R"({"userId":"100","version":"1.0"})", returnJson);
    EXPECT_EQ(ret, ERR_DM_POINT_NULL);
}

/* ================================================================== */
/*  ImportCredential – dispatch logic                                 */
/* ================================================================== */

HWTEST_F(DmCredentialManagerImplTest, ImportCredential_NotRegistered_001, testing::ext::TestSize.Level0)
{
    int32_t ret = credMgr_->ImportCredential("com.unregistered", R"({"processType":1})");
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

HWTEST_F(DmCredentialManagerImplTest, ImportCredential_InvalidJson_001, testing::ext::TestSize.Level0)
{
    RegisterPkg("com.test.app");
    int32_t ret = credMgr_->ImportCredential("com.test.app", "invalid_json");
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

HWTEST_F(DmCredentialManagerImplTest, ImportCredential_MissingProcessType_001, testing::ext::TestSize.Level0)
{
    RegisterPkg("com.test.app");
    int32_t ret = credMgr_->ImportCredential("com.test.app", R"({"authType":1})");
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

HWTEST_F(DmCredentialManagerImplTest, ImportCredential_UnknownProcessType_001, testing::ext::TestSize.Level0)
{
    RegisterPkg("com.test.app");
    int32_t ret = credMgr_->ImportCredential("com.test.app", R"({"processType":99})");
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

HWTEST_F(DmCredentialManagerImplTest, ImportCredential_RemoteExt_001, testing::ext::TestSize.Level0)
{
    RegisterPkg("com.test.app");
    std::string credInfo = R"({"processType":2,"TType":"ext","credentialData":[]})";
    EXPECT_CALL(*hiChainConnector_, addMultiMembersExt(_)).WillOnce(Return(DM_OK));
    EXPECT_CALL(*listener_, OnCredentialResult(_, _, _)).Times(1);
    int32_t ret = credMgr_->ImportCredential("com.test.app", credInfo);
    EXPECT_EQ(ret, DM_OK);
}

HWTEST_F(DmCredentialManagerImplTest, ImportCredential_RemoteExt_Failed_001, testing::ext::TestSize.Level0)
{
    RegisterPkg("com.test.app");
    std::string credInfo = R"({"processType":2,"TType":"ext","credentialData":[]})";
    EXPECT_CALL(*hiChainConnector_, addMultiMembersExt(_)).WillOnce(Return(ERR_DM_FAILED));
    EXPECT_CALL(*listener_, OnCredentialResult(_, _, _)).Times(1);
    int32_t ret = credMgr_->ImportCredential("com.test.app", credInfo);
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

/* ================================================================== */
/*  ImportLocalCredential                                              */
/* ================================================================== */

HWTEST_F(DmCredentialManagerImplTest, ImportLocalCredential_InvalidJson_001, testing::ext::TestSize.Level0)
{
    int32_t ret = credMgr_->ImportLocalCredential("invalid");
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

HWTEST_F(DmCredentialManagerImplTest, ImportLocalCredential_MissingFields_001, testing::ext::TestSize.Level0)
{
    int32_t ret = credMgr_->ImportLocalCredential(R"({"authType":1})");
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

HWTEST_F(DmCredentialManagerImplTest, ImportLocalCredential_BadCredentialDataSize_001, testing::ext::TestSize.Level0)
{
    std::string cred = R"({"authType":1,"userId":"100","credentialData":[]})";
    int32_t ret = credMgr_->ImportLocalCredential(cred);
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

HWTEST_F(DmCredentialManagerImplTest, ImportLocalCredential_SameAccount_001, testing::ext::TestSize.Level0)
{
    std::string cred = R"({"authType":1,"userId":"100","credentialData":[)"
        R"({"credentialType":1,"credentialId":"123",)"
        R"(serverPk":"","pkInfoSignature":"","pkInfo":"",)"
        R"("authCode":"code123","peerDeviceId":""}]})";
    EXPECT_CALL(*hiChainConnector_, CreateGroup(_, _, _, _)).WillOnce(Return(DM_OK));
    int32_t ret = credMgr_->ImportLocalCredential(cred);
    EXPECT_EQ(ret, DM_OK);
}

HWTEST_F(DmCredentialManagerImplTest, ImportLocalCredential_CrossAccount_001, testing::ext::TestSize.Level0)
{
    std::string cred = R"({"authType":2,"userId":"200","credentialData":[)"
        R"({"credentialType":2,"credentialId":"456",)"
        R"(serverPk":"pk","pkInfoSignature":"sig","pkInfo":"info",)"
        R"("authCode":"","peerDeviceId":"peerudid"}]})";
    EXPECT_CALL(*hiChainConnector_, CreateGroup(_, _, _, _)).WillOnce(Return(DM_OK));
    int32_t ret = credMgr_->ImportLocalCredential(cred);
    EXPECT_EQ(ret, DM_OK);
}

HWTEST_F(DmCredentialManagerImplTest, ImportLocalCredential_CreateGroupFailed_001, testing::ext::TestSize.Level0)
{
    std::string cred = R"({"authType":1,"userId":"100","credentialData":[)"
        R"({"credentialType":1,"credentialId":"123",)"
        R"(serverPk":"","pkInfoSignature":"","pkInfo":"",)"
        R"("authCode":"code","peerDeviceId":""}]})";
    EXPECT_CALL(*hiChainConnector_, CreateGroup(_, _, _, _)).WillOnce(Return(ERR_DM_FAILED));
    int32_t ret = credMgr_->ImportLocalCredential(cred);
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

HWTEST_F(DmCredentialManagerImplTest, ImportLocalCredential_NonSym_MissingDevicePk_001, testing::ext::TestSize.Level0)
{
    std::string cred = R"({"authType":2,"userId":"200","credentialData":[)"
        R"({"credentialType":2,"credentialId":"456",)"
        R"(serverPk":"pk","pkInfoSignature":"sig","pkInfo":"",)"
        R"("authCode":"","peerDeviceId":"peer"}]})";
    int32_t ret = credMgr_->ImportLocalCredential(cred);
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

/* ================================================================== */
/*  ImportRemoteCredential                                             */
/* ================================================================== */

HWTEST_F(DmCredentialManagerImplTest, ImportRemoteCredential_InvalidJson_001, testing::ext::TestSize.Level0)
{
    int32_t ret = credMgr_->ImportRemoteCredential("invalid");
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

HWTEST_F(DmCredentialManagerImplTest, ImportRemoteCredential_MissingAuthType_001, testing::ext::TestSize.Level0)
{
    int32_t ret = credMgr_->ImportRemoteCredential(R"({"userId":"100"})");
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

HWTEST_F(DmCredentialManagerImplTest, ImportRemoteCredential_SameAccount_001, testing::ext::TestSize.Level0)
{
    std::string cred = R"({"authType":1,"userId":"100","credentialData":[)"
        R"({"credentialType":1,"credentialId":"123","authCode":"code","peerDeviceId":"peerudid"}]})";
    EXPECT_CALL(*hiChainConnector_, addMultiMembers(_, _, _)).WillOnce(Return(DM_OK));
    int32_t ret = credMgr_->ImportRemoteCredential(cred);
    EXPECT_EQ(ret, DM_OK);
}

HWTEST_F(DmCredentialManagerImplTest, ImportRemoteCredential_CrossAccount_001, testing::ext::TestSize.Level0)
{
    std::string cred = R"({"authType":2,"peerUserId":"200","credentialData":[)"
        R"({"credentialType":2,"credentialId":"456",)"
        R"(serverPk":"pk","pkInfoSignature":"sig","pkInfo":"info",)"
        R"("peerDeviceId":"peerudid"}]})";
    EXPECT_CALL(*hiChainConnector_, addMultiMembers(_, _, _)).WillOnce(Return(DM_OK));
    int32_t ret = credMgr_->ImportRemoteCredential(cred);
    EXPECT_EQ(ret, DM_OK);
}

HWTEST_F(DmCredentialManagerImplTest, ImportRemoteCredential_AddMembersFailed_001, testing::ext::TestSize.Level0)
{
    std::string cred = R"({"authType":1,"userId":"100","credentialData":[)"
        R"({"credentialType":1,"credentialId":"123","authCode":"code","peerDeviceId":"peerudid"}]})";
    EXPECT_CALL(*hiChainConnector_, addMultiMembers(_, _, _)).WillOnce(Return(ERR_DM_FAILED));
    int32_t ret = credMgr_->ImportRemoteCredential(cred);
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

HWTEST_F(DmCredentialManagerImplTest, ImportRemoteCredential_SameAcct_MissingUserId_001, testing::ext::TestSize.Level0)
{
    std::string cred = R"({"authType":1,"credentialData":[)"
        R"({"credentialType":1,"credentialId":"123","authCode":"code","peerDeviceId":"peerudid"}]})";
    int32_t ret = credMgr_->ImportRemoteCredential(cred);
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

HWTEST_F(DmCredentialManagerImplTest, ImportRemoteCredential_CrossAcct_NoPeerUserId_001, testing::ext::TestSize.Level0)
{
    std::string cred = R"({"authType":2,"credentialData":[)"
        R"({"credentialType":2,"credentialId":"456","serverPk":"pk","peerDeviceId":"peerudid"}]})";
    int32_t ret = credMgr_->ImportRemoteCredential(cred);
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

HWTEST_F(DmCredentialManagerImplTest, ImportRemoteCredential_UnknownAuthType_001, testing::ext::TestSize.Level0)
{
    std::string cred = R"({"authType":99,"userId":"100","credentialData":[]})";
    int32_t ret = credMgr_->ImportRemoteCredential(cred);
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

/* ================================================================== */
/*  ImportRemoteCredentialExt                                          */
/* ================================================================== */

HWTEST_F(DmCredentialManagerImplTest, ImportRemoteCredentialExt_001, testing::ext::TestSize.Level0)
{
    EXPECT_CALL(*hiChainConnector_, addMultiMembersExt(_)).WillOnce(Return(DM_OK));
    int32_t ret = credMgr_->ImportRemoteCredentialExt(R"({"key":"value"})");
    EXPECT_EQ(ret, DM_OK);
}

HWTEST_F(DmCredentialManagerImplTest, ImportRemoteCredentialExt_Failed_001, testing::ext::TestSize.Level0)
{
    EXPECT_CALL(*hiChainConnector_, addMultiMembersExt(_)).WillOnce(Return(ERR_DM_FAILED));
    int32_t ret = credMgr_->ImportRemoteCredentialExt(R"({"key":"value"})");
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

/* ================================================================== */
/*  DeleteCredential – dispatch logic                                  */
/* ================================================================== */

HWTEST_F(DmCredentialManagerImplTest, DeleteCredential_NotRegistered_001, testing::ext::TestSize.Level0)
{
    int32_t ret = credMgr_->DeleteCredential("com.unregistered", R"({"processType":1})");
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

HWTEST_F(DmCredentialManagerImplTest, DeleteCredential_InvalidJson_001, testing::ext::TestSize.Level0)
{
    RegisterPkg("com.test.app");
    int32_t ret = credMgr_->DeleteCredential("com.test.app", "invalid");
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

HWTEST_F(DmCredentialManagerImplTest, DeleteCredential_MissingFields_001, testing::ext::TestSize.Level0)
{
    RegisterPkg("com.test.app");
    int32_t ret = credMgr_->DeleteCredential("com.test.app", R"({"processType":1})");
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

HWTEST_F(DmCredentialManagerImplTest, DeleteCredential_Local_001, testing::ext::TestSize.Level0)
{
    RegisterPkg("com.test.app");
    std::string delInfo = R"({"processType":1,"authType":1,"userId":"100"})";
    EXPECT_CALL(*hiChainConnector_, DeleteGroup(_, _, _)).WillOnce(Return(DM_OK));
    int32_t ret = credMgr_->DeleteCredential("com.test.app", delInfo);
    EXPECT_EQ(ret, DM_OK);
}

HWTEST_F(DmCredentialManagerImplTest, DeleteCredential_Remote_001, testing::ext::TestSize.Level0)
{
    RegisterPkg("com.test.app");
    std::string delInfo = R"({"processType":2,"authType":1,"userId":"100",)"
        R"("peerCredentialInfo":[{"peerUserId":"peerudid"}]})";
    EXPECT_CALL(*hiChainConnector_, deleteMultiMembers(_, _, _)).WillOnce(Return(DM_OK));
    int32_t ret = credMgr_->DeleteCredential("com.test.app", delInfo);
    EXPECT_EQ(ret, DM_OK);
}

HWTEST_F(DmCredentialManagerImplTest, DeleteCredential_UnknownProcessType_001, testing::ext::TestSize.Level0)
{
    RegisterPkg("com.test.app");
    std::string delInfo = R"({"processType":99,"authType":1,"userId":"100"})";
    int32_t ret = credMgr_->DeleteCredential("com.test.app", delInfo);
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

/* ================================================================== */
/*  DeleteRemoteCredential                                             */
/* ================================================================== */

HWTEST_F(DmCredentialManagerImplTest, DeleteRemoteCredential_InvalidJson_001, testing::ext::TestSize.Level0)
{
    int32_t ret = credMgr_->DeleteRemoteCredential("invalid");
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

HWTEST_F(DmCredentialManagerImplTest, DeleteRemoteCredential_MissingAuthType_001, testing::ext::TestSize.Level0)
{
    int32_t ret = credMgr_->DeleteRemoteCredential(R"({"userId":"100"})");
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

HWTEST_F(DmCredentialManagerImplTest, DeleteRemoteCredential_SameAccount_001, testing::ext::TestSize.Level0)
{
    std::string delInfo = R"({"authType":1,"userId":"100",)"
        R"("peerCredentialInfo":[{"peerUserId":"peerudid"}]})";
    EXPECT_CALL(*hiChainConnector_, deleteMultiMembers(_, _, _)).WillOnce(Return(DM_OK));
    int32_t ret = credMgr_->DeleteRemoteCredential(delInfo);
    EXPECT_EQ(ret, DM_OK);
}

HWTEST_F(DmCredentialManagerImplTest, DeleteRemoteCredential_CrossAccount_001, testing::ext::TestSize.Level0)
{
    std::string delInfo = R"({"authType":2,"peerUserId":"200",)"
        R"("peerCredentialInfo":[{"peerUserId":"peerudid"}]})";
    EXPECT_CALL(*hiChainConnector_, deleteMultiMembers(_, _, _)).WillOnce(Return(DM_OK));
    int32_t ret = credMgr_->DeleteRemoteCredential(delInfo);
    EXPECT_EQ(ret, DM_OK);
}

HWTEST_F(DmCredentialManagerImplTest, DeleteRemoteCredential_DeleteFailed_001, testing::ext::TestSize.Level0)
{
    std::string delInfo = R"({"authType":1,"userId":"100",)"
        R"("peerCredentialInfo":[{"peerUserId":"peerudid"}]})";
    EXPECT_CALL(*hiChainConnector_, deleteMultiMembers(_, _, _)).WillOnce(Return(ERR_DM_FAILED));
    int32_t ret = credMgr_->DeleteRemoteCredential(delInfo);
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

HWTEST_F(DmCredentialManagerImplTest, DeleteRemoteCredential_SameAcct_MissingUserId_001, testing::ext::TestSize.Level0)
{
    std::string delInfo = R"({"authType":1,"peerCredentialInfo":[{"peerUserId":"peerudid"}]})";
    int32_t ret = credMgr_->DeleteRemoteCredential(delInfo);
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

HWTEST_F(DmCredentialManagerImplTest, DeleteRemoteCredential_CrossAcct_NoPeerUserId_001, testing::ext::TestSize.Level0)
{
    std::string delInfo = R"({"authType":2,"peerCredentialInfo":[{"peerUserId":"peerudid"}]})";
    int32_t ret = credMgr_->DeleteRemoteCredential(delInfo);
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

HWTEST_F(DmCredentialManagerImplTest, DeleteRemoteCredential_MissingPeerCredInfo_001, testing::ext::TestSize.Level0)
{
    std::string delInfo = R"({"authType":1,"userId":"100"})";
    int32_t ret = credMgr_->DeleteRemoteCredential(delInfo);
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

/* ================================================================== */
/*  OnGroupResult                                                      */
/* ================================================================== */

HWTEST_F(DmCredentialManagerImplTest, OnGroupResult_MatchingRequestId_001, testing::ext::TestSize.Level0)
{
    RegisterPkg("com.test.app");
    EXPECT_CALL(*listener_, OnCredentialResult(_, _, _)).Times(1);
    credMgr_->OnGroupResult(0, 1, "success");
}

HWTEST_F(DmCredentialManagerImplTest, OnGroupResult_NonMatchingRequestId_001, testing::ext::TestSize.Level0)
{
    RegisterPkg("com.test.app");
    /* Set requestId_ to a non-zero value via ImportLocalCredential path */
    std::string cred = R"({"authType":1,"userId":"100","credentialData":[)"
        R"({"credentialType":1,"credentialId":"1","authCode":"c","peerDeviceId":""}]})";
    EXPECT_CALL(*hiChainConnector_, CreateGroup(_, _, _, _)).WillOnce(Return(DM_OK));
    credMgr_->ImportLocalCredential(cred);
    /* OnGroupResult with wrong requestId – should be ignored */
    EXPECT_CALL(*listener_, OnCredentialResult(_, _, _)).Times(0);
    credMgr_->OnGroupResult(999999, 1, "success");
}

HWTEST_F(DmCredentialManagerImplTest, OnGroupResult_NullListener_001, testing::ext::TestSize.Level0)
{
    auto mgr = std::make_shared<DmCredentialManager>(hiChainConnector_, nullptr);
    mgr->OnGroupResult(0, 1, "success");
    SUCCEED();
}

/* ================================================================== */
/*  OnGroupResultExt                                                   */
/* ================================================================== */

HWTEST_F(DmCredentialManagerImplTest, OnGroupResultExt_001, testing::ext::TestSize.Level0)
{
    RegisterPkg("com.test.app");
    EXPECT_CALL(*listener_, OnCredentialResult(_, _, _)).Times(1);
    credMgr_->OnGroupResultExt(DM_OK, "success");
}

HWTEST_F(DmCredentialManagerImplTest, OnGroupResultExt_NullListener_001, testing::ext::TestSize.Level0)
{
    auto mgr = std::make_shared<DmCredentialManager>(hiChainConnector_, nullptr);
    mgr->OnGroupResultExt(DM_OK, "success");
    SUCCEED();
}

/* ================================================================== */
/*  HandleCredentialAuthStatus                                         */
/* ================================================================== */

HWTEST_F(DmCredentialManagerImplTest, HandleCredentialAuthStatus_001, testing::ext::TestSize.Level0)
{
    RegisterPkg("com.test.app");
    EXPECT_CALL(*listener_, OnCredentialAuthStatus(_, _, _, _)).Times(1);
    credMgr_->HandleCredentialAuthStatus(R"({"deviceList":[]})", 1, DM_OK);
}

HWTEST_F(DmCredentialManagerImplTest, HandleCredentialAuthStatus_NullListener_001, testing::ext::TestSize.Level0)
{
    auto mgr = std::make_shared<DmCredentialManager>(hiChainConnector_, nullptr);
    mgr->HandleCredentialAuthStatus("[]", 1, 0);
    SUCCEED();
}

/* ================================================================== */
/*  ImportCredential via dispatch (processType == LOCAL)               */
/* ================================================================== */

HWTEST_F(DmCredentialManagerImplTest, ImportCredential_Local_001, testing::ext::TestSize.Level0)
{
    RegisterPkg("com.test.app");
    std::string cred = R"({"processType":1,"authType":1,"userId":"100","credentialData":[)"
        R"({"credentialType":1,"credentialId":"1","authCode":"code","peerDeviceId":""}]})";
    EXPECT_CALL(*hiChainConnector_, CreateGroup(_, _, _, _)).WillOnce(Return(DM_OK));
    int32_t ret = credMgr_->ImportCredential("com.test.app", cred);
    EXPECT_EQ(ret, DM_OK);
}

HWTEST_F(DmCredentialManagerImplTest, ImportCredential_Remote_001, testing::ext::TestSize.Level0)
{
    RegisterPkg("com.test.app");
    std::string cred = R"({"processType":2,"authType":1,"userId":"100","credentialData":[)"
        R"({"credentialType":1,"credentialId":"1","authCode":"code","peerDeviceId":"peer"}]})";
    EXPECT_CALL(*hiChainConnector_, addMultiMembers(_, _, _)).WillOnce(Return(DM_OK));
    int32_t ret = credMgr_->ImportCredential("com.test.app", cred);
    EXPECT_EQ(ret, DM_OK);
}

/* ================================================================== */
/*  DeleteCredential via dispatch – local failed, remote failed        */
/* ================================================================== */

HWTEST_F(DmCredentialManagerImplTest, DeleteCredential_Local_Failed_001, testing::ext::TestSize.Level0)
{
    RegisterPkg("com.test.app");
    std::string delInfo = R"({"processType":1,"authType":2,"userId":"200"})";
    EXPECT_CALL(*hiChainConnector_, DeleteGroup(_, _, _)).WillOnce(Return(ERR_DM_FAILED));
    int32_t ret = credMgr_->DeleteCredential("com.test.app", delInfo);
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

HWTEST_F(DmCredentialManagerImplTest, DeleteCredential_Remote_Failed_001, testing::ext::TestSize.Level0)
{
    RegisterPkg("com.test.app");
    std::string delInfo = R"({"processType":2,"authType":1,"userId":"100",)"
        R"("peerCredentialInfo":[{"peerUserId":"peerudid"}]})";
    EXPECT_CALL(*hiChainConnector_, deleteMultiMembers(_, _, _)).WillOnce(Return(ERR_DM_FAILED));
    int32_t ret = credMgr_->DeleteCredential("com.test.app", delInfo);
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

/* ================================================================== */
/*  DeleteCredential – CrossAccount (authType mapping)                */
/* ================================================================== */

HWTEST_F(DmCredentialManagerImplTest, DeleteCredential_Local_CrossAccount_001, testing::ext::TestSize.Level0)
{
    RegisterPkg("com.test.app");
    std::string delInfo = R"({"processType":1,"authType":2,"userId":"200"})";
    EXPECT_CALL(*hiChainConnector_, DeleteGroup(_, _, _)).WillOnce(Return(DM_OK));
    int32_t ret = credMgr_->DeleteCredential("com.test.app", delInfo);
    EXPECT_EQ(ret, DM_OK);
}

/* ================================================================== */
/*  ImportLocalCredential – Unknown credentialType                    */
/* ================================================================== */

HWTEST_F(DmCredentialManagerImplTest, ImportLocalCredential_UnknownCredentialType_001, testing::ext::TestSize.Level0)
{
    std::string cred = R"({"authType":1,"userId":"100","credentialData":[)"
        R"({"credentialType":99,"credentialId":"1","authCode":"code","peerDeviceId":""}]})";
    int32_t ret = credMgr_->ImportLocalCredential(cred);
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

/* ================================================================== */
/*  Register + UnRegister round-trip                                   */
/* ================================================================== */

HWTEST_F(DmCredentialManagerImplTest, RegisterUnRegister_RoundTrip_001, testing::ext::TestSize.Level0)
{
    EXPECT_CALL(*hiChainConnector_, RegisterHiChainGroupCallback(_)).WillOnce(Return(DM_OK));
    EXPECT_CALL(*hiChainConnector_, UnRegisterHiChainGroupCallback()).WillOnce(Return(DM_OK));
    EXPECT_EQ(credMgr_->RegisterCredentialCallback("com.roundtrip"), DM_OK);
    EXPECT_EQ(credMgr_->UnRegisterCredentialCallback("com.roundtrip"), DM_OK);
}

HWTEST_F(DmCredentialManagerImplTest, RegisterUnRegister_MultipleApps_001, testing::ext::TestSize.Level0)
{
    EXPECT_CALL(*hiChainConnector_, RegisterHiChainGroupCallback(_)).Times(3).WillRepeatedly(Return(DM_OK));
    EXPECT_CALL(*hiChainConnector_, UnRegisterHiChainGroupCallback()).Times(3).WillRepeatedly(Return(DM_OK));
    EXPECT_EQ(credMgr_->RegisterCredentialCallback("com.app1"), DM_OK);
    EXPECT_EQ(credMgr_->RegisterCredentialCallback("com.app2"), DM_OK);
    EXPECT_EQ(credMgr_->RegisterCredentialCallback("com.app3"), DM_OK);
    EXPECT_EQ(credMgr_->UnRegisterCredentialCallback("com.app2"), DM_OK);
    EXPECT_EQ(credMgr_->UnRegisterCredentialCallback("com.app1"), DM_OK);
    EXPECT_EQ(credMgr_->UnRegisterCredentialCallback("com.app3"), DM_OK);
}

/* ================================================================== */
/*  ImportLocalCredential – NonSymmetry success path                  */
/* ================================================================== */

HWTEST_F(DmCredentialManagerImplTest, ImportLocalCredential_NonSymmetry_Success_001, testing::ext::TestSize.Level0)
{
    std::string cred = R"({"authType":2,"userId":"200","version":"1.0","deviceId":"dev123","devicePk":"pk123",)"
        R"("credentialData":[{"credentialType":2,"credentialId":"456","serverPk":"serverPk",)"
        R"("pkInfoSignature":"sig","pkInfo":"info","authCode":"","peerDeviceId":"peer"}]})";
    EXPECT_CALL(*hiChainConnector_, CreateGroup(_, _, _, _)).WillOnce(Return(DM_OK));
    int32_t ret = credMgr_->ImportLocalCredential(cred);
    EXPECT_EQ(ret, DM_OK);
}

/* ================================================================== */
/*  RequestCredential – connector returns failure                     */
/* ================================================================== */

HWTEST_F(DmCredentialManagerImplTest, RequestCredential_ConnectorFailed_001, testing::ext::TestSize.Level0)
{
    std::string reqJson = R"({"userId":"100","version":"1.0"})";
    std::string returnJson;
    EXPECT_CALL(*hiChainConnector_, getRegisterInfo(_, _)).WillOnce(Return(ERR_DM_FAILED));
    int32_t ret = credMgr_->RequestCredential(reqJson, returnJson);
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

/* ================================================================== */
/*  ImportRemoteCredential – GetAddDeviceList failure                 */
/* ================================================================== */

HWTEST_F(DmCredentialManagerImplTest, ImportRemoteCredential_BadCredentialData_001, testing::ext::TestSize.Level0)
{
    std::string cred = R"({"authType":1,"userId":"100","credentialData":"not_array"})";
    int32_t ret = credMgr_->ImportRemoteCredential(cred);
    EXPECT_EQ(ret, ERR_DM_FAILED);
}

} // namespace DistributedHardware
} // namespace OHOS

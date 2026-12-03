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

#include <cstring>
#include <gtest/gtest.h>
#include <memory>
#include <string>
#include <vector>

#include "crypto_mgr_3rd.h"
#include "dm_constants_3rd.h"
#include "dm_error_type_3rd.h"
#include "dm_log_3rd.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace DistributedHardware {
namespace {
constexpr uint32_t SESSION_KEY_LENGTH_16 = 16;
constexpr uint32_t SESSION_KEY_LENGTH_32 = 32;
constexpr uint32_t SESSION_KEY_LENGTH_64 = 64;
constexpr uint32_t SESSION_KEY_LENGTH_MAX = 512;
constexpr uint32_t INVALID_SESSION_KEY_LENGTH = 513;
const std::string TEST_MESSAGE = "hello world";
constexpr size_t AES_GCM_OVERHEAD_LEN = 28;
}

class CryptoMgr3rdTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();

    static std::shared_ptr<CryptoMgr3rd> cryptoMgr3rd_;
};

void CryptoMgr3rdTest::SetUpTestCase()
{
    LOGI("CryptoMgr3rdTest::SetUpTestCase");
}

void CryptoMgr3rdTest::TearDownTestCase()
{
    LOGI("CryptoMgr3rdTest::TearDownTestCase");
}

void CryptoMgr3rdTest::SetUp()
{
    cryptoMgr3rd_ = std::make_shared<CryptoMgr3rd>();
}

void CryptoMgr3rdTest::TearDown()
{
    cryptoMgr3rd_ = nullptr;
}

std::shared_ptr<CryptoMgr3rd> CryptoMgr3rdTest::cryptoMgr3rd_;

/**
 * @tc.name: ProcessSessionKey_001
 * @tc.desc: Test ProcessSessionKey with null session key
 * @tc.type: FUNC
 */
HWTEST_F(CryptoMgr3rdTest, ProcessSessionKey_001, TestSize.Level1)
{
    int32_t ret = cryptoMgr3rd_->ProcessSessionKey(nullptr, SESSION_KEY_LENGTH_32);
    EXPECT_EQ(ret, ERR_DM_PROCESS_SESSION_KEY_FAILED);
}

/**
 * @tc.name: ProcessSessionKey_002
 * @tc.desc: Test ProcessSessionKey with invalid session key length which exceeds the limit
 * @tc.type: FUNC
 */
HWTEST_F(CryptoMgr3rdTest, ProcessSessionKey_002, TestSize.Level1)
{
    std::vector<uint8_t> sessionKey(INVALID_SESSION_KEY_LENGTH, 0x01);
    int32_t ret = cryptoMgr3rd_->ProcessSessionKey(sessionKey.data(), sessionKey.size());
    EXPECT_EQ(ret, ERR_DM_PROCESS_SESSION_KEY_FAILED);
}

/**
 * @tc.name: ProcessSessionKey_003
 * @tc.desc: Test ProcessSessionKey with a 16 bytes session key
 * @tc.type: FUNC
 */
HWTEST_F(CryptoMgr3rdTest, ProcessSessionKey_003, TestSize.Level1)
{
    std::vector<uint8_t> sessionKey(SESSION_KEY_LENGTH_16, 0x12);
    int32_t ret = cryptoMgr3rd_->ProcessSessionKey(sessionKey.data(), sessionKey.size());
    EXPECT_EQ(ret, DM_OK);
    std::vector<uint8_t> result = cryptoMgr3rd_->GetSessionKey();
    EXPECT_EQ(result.size(), SESSION_KEY_LENGTH_16);
    EXPECT_EQ(memcmp(result.data(), sessionKey.data(), sessionKey.size()), 0);
}

/**
 * @tc.name: ProcessSessionKey_004
 * @tc.desc: Test ProcessSessionKey with a 32 bytes session key
 * @tc.type: FUNC
 */
HWTEST_F(CryptoMgr3rdTest, ProcessSessionKey_004, TestSize.Level1)
{
    std::vector<uint8_t> sessionKey(SESSION_KEY_LENGTH_32, 0x34);
    int32_t ret = cryptoMgr3rd_->ProcessSessionKey(sessionKey.data(), sessionKey.size());
    EXPECT_EQ(ret, DM_OK);
    std::vector<uint8_t> result = cryptoMgr3rd_->GetSessionKey();
    EXPECT_EQ(result.size(), SESSION_KEY_LENGTH_32);
    EXPECT_EQ(memcmp(result.data(), sessionKey.data(), sessionKey.size()), 0);
}

/**
 * @tc.name: ProcessSessionKey_005
 * @tc.desc: Test ProcessSessionKey with a 64 bytes session key
 * @tc.type: FUNC
 */
HWTEST_F(CryptoMgr3rdTest, ProcessSessionKey_005, TestSize.Level1)
{
    std::vector<uint8_t> sessionKey(SESSION_KEY_LENGTH_64, 0x56);
    int32_t ret = cryptoMgr3rd_->ProcessSessionKey(sessionKey.data(), sessionKey.size());
    EXPECT_EQ(ret, DM_OK);
    std::vector<uint8_t> result = cryptoMgr3rd_->GetSessionKey();
    EXPECT_EQ(result.size(), SESSION_KEY_LENGTH_64);
}

/**
 * @tc.name: ProcessSessionKey_006
 * @tc.desc: Test ProcessSessionKey with the maximum 512 bytes session key
 * @tc.type: FUNC
 */
HWTEST_F(CryptoMgr3rdTest, ProcessSessionKey_006, TestSize.Level1)
{
    std::vector<uint8_t> sessionKey(SESSION_KEY_LENGTH_MAX, 0x78);
    int32_t ret = cryptoMgr3rd_->ProcessSessionKey(sessionKey.data(), sessionKey.size());
    EXPECT_EQ(ret, DM_OK);
    std::vector<uint8_t> result = cryptoMgr3rd_->GetSessionKey();
    EXPECT_EQ(result.size(), SESSION_KEY_LENGTH_MAX);
}

/**
 * @tc.name: ProcessSessionKey_007
 * @tc.desc: Test ProcessSessionKey twice, the second key replaces the first one
 * @tc.type: FUNC
 */
HWTEST_F(CryptoMgr3rdTest, ProcessSessionKey_007, TestSize.Level1)
{
    std::vector<uint8_t> firstKey(SESSION_KEY_LENGTH_32, 0x11);
    int32_t firstRet = cryptoMgr3rd_->ProcessSessionKey(firstKey.data(), firstKey.size());
    EXPECT_EQ(firstRet, DM_OK);
    std::vector<uint8_t> secondKey(SESSION_KEY_LENGTH_32, 0x22);
    int32_t secondRet = cryptoMgr3rd_->ProcessSessionKey(secondKey.data(), secondKey.size());
    EXPECT_EQ(secondRet, DM_OK);
    std::vector<uint8_t> result = cryptoMgr3rd_->GetSessionKey();
    EXPECT_EQ(result.size(), SESSION_KEY_LENGTH_32);
    EXPECT_EQ(memcmp(result.data(), secondKey.data(), secondKey.size()), 0);
}

/**
 * @tc.name: GetSessionKey_001
 * @tc.desc: Test GetSessionKey before the session key is processed
 * @tc.type: FUNC
 */
HWTEST_F(CryptoMgr3rdTest, GetSessionKey_001, TestSize.Level1)
{
    std::vector<uint8_t> result = cryptoMgr3rd_->GetSessionKey();
    EXPECT_TRUE(result.empty());
}

/**
 * @tc.name: ClearSessionKey_001
 * @tc.desc: Test ClearSessionKey after the session key is processed
 * @tc.type: FUNC
 */
HWTEST_F(CryptoMgr3rdTest, ClearSessionKey_001, TestSize.Level1)
{
    std::vector<uint8_t> sessionKey(SESSION_KEY_LENGTH_32, 0x33);
    cryptoMgr3rd_->ProcessSessionKey(sessionKey.data(), sessionKey.size());
    EXPECT_FALSE(cryptoMgr3rd_->GetSessionKey().empty());
    cryptoMgr3rd_->ClearSessionKey();
    std::vector<uint8_t> result = cryptoMgr3rd_->GetSessionKey();
    EXPECT_TRUE(result.empty());
}

/**
 * @tc.name: ClearSessionKey_002
 * @tc.desc: Test ClearSessionKey when no session key has been processed
 * @tc.type: FUNC
 */
HWTEST_F(CryptoMgr3rdTest, ClearSessionKey_002, TestSize.Level1)
{
    cryptoMgr3rd_->ClearSessionKey();
    std::vector<uint8_t> result = cryptoMgr3rd_->GetSessionKey();
    EXPECT_TRUE(result.empty());
}

/**
 * @tc.name: EncryptMessage_001
 * @tc.desc: Test EncryptMessage before the session key is processed
 * @tc.type: FUNC
 */
HWTEST_F(CryptoMgr3rdTest, EncryptMessage_001, TestSize.Level1)
{
    std::string outputMsg;
    int32_t ret = cryptoMgr3rd_->EncryptMessage(TEST_MESSAGE, outputMsg);
    EXPECT_EQ(ret, ERR_DM_CRYPTO_OPT_FAILED);
    EXPECT_TRUE(outputMsg.empty());
}

/**
 * @tc.name: EncryptMessage_002
 * @tc.desc: Test EncryptMessage with empty message
 * @tc.type: FUNC
 */
HWTEST_F(CryptoMgr3rdTest, EncryptMessage_002, TestSize.Level1)
{
    std::vector<uint8_t> sessionKey(SESSION_KEY_LENGTH_32, 0x44);
    cryptoMgr3rd_->ProcessSessionKey(sessionKey.data(), sessionKey.size());
    std::string outputMsg;
    int32_t ret = cryptoMgr3rd_->EncryptMessage("", outputMsg);
    EXPECT_EQ(ret, ERR_DM_CRYPTO_OPT_FAILED);
    EXPECT_TRUE(outputMsg.empty());
}

/**
 * @tc.name: EncryptMessage_003
 * @tc.desc: Test EncryptMessage with a 512 bytes session key which is out of cipher key range
 * @tc.type: FUNC
 */
HWTEST_F(CryptoMgr3rdTest, EncryptMessage_003, TestSize.Level1)
{
    std::vector<uint8_t> sessionKey(SESSION_KEY_LENGTH_MAX, 0x55);
    cryptoMgr3rd_->ProcessSessionKey(sessionKey.data(), sessionKey.size());
    std::string outputMsg;
    int32_t ret = cryptoMgr3rd_->EncryptMessage(TEST_MESSAGE, outputMsg);
    EXPECT_EQ(ret, ERR_DM_CRYPTO_OPT_FAILED);
}

/**
 * @tc.name: EncryptMessage_004
 * @tc.desc: Test EncryptMessage with a valid session key and message
 * @tc.type: FUNC
 */
HWTEST_F(CryptoMgr3rdTest, EncryptMessage_004, TestSize.Level1)
{
    std::vector<uint8_t> sessionKey(SESSION_KEY_LENGTH_32, 0x66);
    cryptoMgr3rd_->ProcessSessionKey(sessionKey.data(), sessionKey.size());
    std::string outputMsg;
    int32_t ret = cryptoMgr3rd_->EncryptMessage(TEST_MESSAGE, outputMsg);
    EXPECT_EQ(ret, DM_OK);
    EXPECT_EQ(outputMsg.size(), (TEST_MESSAGE.size() + AES_GCM_OVERHEAD_LEN) * 2);
}

/**
 * @tc.name: EncryptMessage_005
 * @tc.desc: Test EncryptMessage twice generates different cipher text because of random iv
 * @tc.type: FUNC
 */
HWTEST_F(CryptoMgr3rdTest, EncryptMessage_005, TestSize.Level1)
{
    std::vector<uint8_t> sessionKey(SESSION_KEY_LENGTH_32, 0x77);
    cryptoMgr3rd_->ProcessSessionKey(sessionKey.data(), sessionKey.size());
    std::string firstOutput;
    std::string secondOutput;
    int32_t firstRet = cryptoMgr3rd_->EncryptMessage(TEST_MESSAGE, firstOutput);
    int32_t secondRet = cryptoMgr3rd_->EncryptMessage(TEST_MESSAGE, secondOutput);
    EXPECT_EQ(firstRet, DM_OK);
    EXPECT_EQ(secondRet, DM_OK);
    EXPECT_NE(firstOutput, secondOutput);
}

/**
 * @tc.name: DecryptMessage_001
 * @tc.desc: Test DecryptMessage before the session key is processed
 * @tc.type: FUNC
 */
HWTEST_F(CryptoMgr3rdTest, DecryptMessage_001, TestSize.Level1)
{
    std::string outputMsg;
    int32_t ret = cryptoMgr3rd_->DecryptMessage("aabbccdd", outputMsg);
    EXPECT_EQ(ret, ERR_DM_CRYPTO_OPT_FAILED);
    EXPECT_TRUE(outputMsg.empty());
}

/**
 * @tc.name: DecryptMessage_002
 * @tc.desc: Test DecryptMessage with a too short input message
 * @tc.type: FUNC
 */
HWTEST_F(CryptoMgr3rdTest, DecryptMessage_002, TestSize.Level1)
{
    std::vector<uint8_t> sessionKey(SESSION_KEY_LENGTH_32, 0x88);
    cryptoMgr3rd_->ProcessSessionKey(sessionKey.data(), sessionKey.size());
    std::string outputMsg;
    int32_t ret = cryptoMgr3rd_->DecryptMessage("aabbccdd", outputMsg);
    EXPECT_EQ(ret, ERR_DM_CRYPTO_PARA_INVALID);
    EXPECT_TRUE(outputMsg.empty());
}

/**
 * @tc.name: DecryptMessage_003
 * @tc.desc: Test DecryptMessage with invalid hex string
 * @tc.type: FUNC
 */
HWTEST_F(CryptoMgr3rdTest, DecryptMessage_003, TestSize.Level1)
{
    std::vector<uint8_t> sessionKey(SESSION_KEY_LENGTH_32, 0x99);
    cryptoMgr3rd_->ProcessSessionKey(sessionKey.data(), sessionKey.size());
    std::string inputMsg((AES_GCM_OVERHEAD_LEN + 4) * 2, 'g');
    std::string outputMsg;
    int32_t ret = cryptoMgr3rd_->DecryptMessage(inputMsg, outputMsg);
    EXPECT_NE(ret, DM_OK);
    EXPECT_TRUE(outputMsg.empty());
}

/**
 * @tc.name: DecryptMessage_004
 * @tc.desc: Test DecryptMessage with empty input message
 * @tc.type: FUNC
 */
HWTEST_F(CryptoMgr3rdTest, DecryptMessage_004, TestSize.Level1)
{
    std::vector<uint8_t> sessionKey(SESSION_KEY_LENGTH_32, 0xaa);
    cryptoMgr3rd_->ProcessSessionKey(sessionKey.data(), sessionKey.size());
    std::string outputMsg;
    int32_t ret = cryptoMgr3rd_->DecryptMessage("", outputMsg);
    EXPECT_EQ(ret, ERR_DM_CRYPTO_PARA_INVALID);
    EXPECT_TRUE(outputMsg.empty());
}

/**
 * @tc.name: EncryptAndDecryptMessage_001
 * @tc.desc: Test encrypt and decrypt round trip with a normal message
 * @tc.type: FUNC
 */
HWTEST_F(CryptoMgr3rdTest, EncryptAndDecryptMessage_001, TestSize.Level1)
{
    std::vector<uint8_t> sessionKey(SESSION_KEY_LENGTH_32, 0xbb);
    cryptoMgr3rd_->ProcessSessionKey(sessionKey.data(), sessionKey.size());
    std::string cipherMsg;
    int32_t encryptRet = cryptoMgr3rd_->EncryptMessage(TEST_MESSAGE, cipherMsg);
    EXPECT_EQ(encryptRet, DM_OK);
    std::string plainMsg;
    int32_t decryptRet = cryptoMgr3rd_->DecryptMessage(cipherMsg, plainMsg);
    EXPECT_EQ(decryptRet, DM_OK);
    EXPECT_EQ(plainMsg, TEST_MESSAGE);
}

/**
 * @tc.name: EncryptAndDecryptMessage_002
 * @tc.desc: Test encrypt and decrypt round trip with a long message
 * @tc.type: FUNC
 */
HWTEST_F(CryptoMgr3rdTest, EncryptAndDecryptMessage_002, TestSize.Level1)
{
    std::vector<uint8_t> sessionKey(SESSION_KEY_LENGTH_32, 0xcc);
    cryptoMgr3rd_->ProcessSessionKey(sessionKey.data(), sessionKey.size());
    std::string longMessage(1024, 'x');
    std::string cipherMsg;
    int32_t encryptRet = cryptoMgr3rd_->EncryptMessage(longMessage, cipherMsg);
    EXPECT_EQ(encryptRet, DM_OK);
    EXPECT_EQ(cipherMsg.size(), (longMessage.size() + AES_GCM_OVERHEAD_LEN) * 2);
    std::string plainMsg;
    int32_t decryptRet = cryptoMgr3rd_->DecryptMessage(cipherMsg, plainMsg);
    EXPECT_EQ(decryptRet, DM_OK);
    EXPECT_EQ(plainMsg, longMessage);
}

/**
 * @tc.name: EncryptAndDecryptMessage_003
 * @tc.desc: Test encrypt and decrypt round trip with a 16 bytes session key
 * @tc.type: FUNC
 */
HWTEST_F(CryptoMgr3rdTest, EncryptAndDecryptMessage_003, TestSize.Level1)
{
    std::vector<uint8_t> sessionKey(SESSION_KEY_LENGTH_16, 0xdd);
    cryptoMgr3rd_->ProcessSessionKey(sessionKey.data(), sessionKey.size());
    std::string cipherMsg;
    int32_t encryptRet = cryptoMgr3rd_->EncryptMessage(TEST_MESSAGE, cipherMsg);
    EXPECT_EQ(encryptRet, DM_OK);
    std::string plainMsg;
    int32_t decryptRet = cryptoMgr3rd_->DecryptMessage(cipherMsg, plainMsg);
    EXPECT_EQ(decryptRet, DM_OK);
    EXPECT_EQ(plainMsg, TEST_MESSAGE);
}

/**
 * @tc.name: EncryptAndDecryptMessage_004
 * @tc.desc: Test decrypt with a different session key fails
 * @tc.type: FUNC
 */
HWTEST_F(CryptoMgr3rdTest, EncryptAndDecryptMessage_004, TestSize.Level1)
{
    std::vector<uint8_t> encryptKey(SESSION_KEY_LENGTH_32, 0xee);
    cryptoMgr3rd_->ProcessSessionKey(encryptKey.data(), encryptKey.size());
    std::string cipherMsg;
    int32_t encryptRet = cryptoMgr3rd_->EncryptMessage(TEST_MESSAGE, cipherMsg);
    EXPECT_EQ(encryptRet, DM_OK);

    std::vector<uint8_t> decryptKey(SESSION_KEY_LENGTH_32, 0xff);
    cryptoMgr3rd_->ProcessSessionKey(decryptKey.data(), decryptKey.size());
    std::string plainMsg;
    int32_t decryptRet = cryptoMgr3rd_->DecryptMessage(cipherMsg, plainMsg);
    EXPECT_EQ(decryptRet, ERR_DM_CRYPTO_OPT_FAILED);
    EXPECT_TRUE(plainMsg.empty());
}

/**
 * @tc.name: EncryptAndDecryptMessage_005
 * @tc.desc: Test decrypt after the session key is cleared fails
 * @tc.type: FUNC
 */
HWTEST_F(CryptoMgr3rdTest, EncryptAndDecryptMessage_005, TestSize.Level1)
{
    std::vector<uint8_t> sessionKey(SESSION_KEY_LENGTH_32, 0xef);
    cryptoMgr3rd_->ProcessSessionKey(sessionKey.data(), sessionKey.size());
    std::string cipherMsg;
    int32_t encryptRet = cryptoMgr3rd_->EncryptMessage(TEST_MESSAGE, cipherMsg);
    EXPECT_EQ(encryptRet, DM_OK);
    cryptoMgr3rd_->ClearSessionKey();
    std::string plainMsg;
    int32_t decryptRet = cryptoMgr3rd_->DecryptMessage(cipherMsg, plainMsg);
    EXPECT_EQ(decryptRet, ERR_DM_CRYPTO_OPT_FAILED);
    EXPECT_TRUE(plainMsg.empty());
}

/**
 * @tc.name: CryptoMgr3rd_IndependentInstance_001
 * @tc.desc: Test two CryptoMgr3rd instances keep their own session keys
 * @tc.type: FUNC
 */
HWTEST_F(CryptoMgr3rdTest, CryptoMgr3rd_IndependentInstance_001, TestSize.Level1)
{
    std::shared_ptr<CryptoMgr3rd> firstMgr = std::make_shared<CryptoMgr3rd>();
    std::shared_ptr<CryptoMgr3rd> secondMgr = std::make_shared<CryptoMgr3rd>();
    std::vector<uint8_t> firstKey(SESSION_KEY_LENGTH_32, 0x01);
    std::vector<uint8_t> secondKey(SESSION_KEY_LENGTH_32, 0x02);
    EXPECT_EQ(firstMgr->ProcessSessionKey(firstKey.data(), firstKey.size()), DM_OK);
    EXPECT_EQ(secondMgr->ProcessSessionKey(secondKey.data(), secondKey.size()), DM_OK);
    EXPECT_EQ(firstMgr->GetSessionKey().size(), SESSION_KEY_LENGTH_32);
    EXPECT_EQ(secondMgr->GetSessionKey().size(), SESSION_KEY_LENGTH_32);
    EXPECT_EQ(memcmp(firstMgr->GetSessionKey().data(), firstKey.data(), firstKey.size()), 0);
    EXPECT_EQ(memcmp(secondMgr->GetSessionKey().data(), secondKey.data(), secondKey.size()), 0);
    firstMgr->ClearSessionKey();
    EXPECT_TRUE(firstMgr->GetSessionKey().empty());
    EXPECT_FALSE(secondMgr->GetSessionKey().empty());
}
} // namespace DistributedHardware
} // namespace OHOS

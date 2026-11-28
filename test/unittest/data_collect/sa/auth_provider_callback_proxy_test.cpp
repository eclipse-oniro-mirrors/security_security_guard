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

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "security_guard_define.h"
#define private public
#define protected public
#include "auth_client_info.h"
#include "auth_provider_callback_proxy.h"
#include "security_event_query_callback_proxy.h"
#undef private
#undef protected

#ifdef SECURITY_GUARD_AUTH_EVENT_ENABLE
using namespace testing;
using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::Security;
using namespace OHOS::Security::SecurityGuard;

namespace {
class AuthProviderCallbackProxyTest : public testing::Test {
public:
    static void SetUpTestCase() {}
    static void TearDownTestCase() {}
    void SetUp() override {}
    void TearDown() override {}
};

sptr<MockRemoteObject> CreateRemoteObject()
{
    auto obj = sptr<MockRemoteObject>(new (std::nothrow) MockRemoteObject());
    return obj;
}
}

// 正常路径: 空 clientInfos 列表
HWTEST_F(AuthProviderCallbackProxyTest, OnClientStatusChanged001, TestSize.Level0)
{
    auto remote = CreateRemoteObject();
    EXPECT_CALL(*remote, SendRequest(_, _, _, _)).WillOnce(Return(SUCCESS));
    AuthProviderCallbackProxy proxy(remote);
    std::vector<AuthClientInfo> clientsInfo;
    int32_t ret = proxy.OnClientStatusChanged(clientsInfo);
    EXPECT_EQ(ret, SUCCESS);
}

// 正常路径: 多个 clientInfo
HWTEST_F(AuthProviderCallbackProxyTest, OnClientStatusChanged002, TestSize.Level0)
{
    auto remote = CreateRemoteObject();
    EXPECT_CALL(*remote, SendRequest(_, _, _, _)).WillOnce(Return(SUCCESS));
    AuthProviderCallbackProxy proxy(remote);
    std::vector<AuthClientInfo> clientsInfo;
    AuthClientInfo info1;
    info1.SetClientId("client1");
    clientsInfo.push_back(info1);
    AuthClientInfo info2;
    info2.SetClientId("client2");
    clientsInfo.push_back(info2);
    int32_t ret = proxy.OnClientStatusChanged(clientsInfo);
    EXPECT_EQ(ret, SUCCESS);
}

// remote 为 null: 应返回 NULL_OBJECT
HWTEST_F(AuthProviderCallbackProxyTest, OnClientStatusChangedNullRemote003, TestSize.Level0)
{
    AuthProviderCallbackProxy proxy(nullptr);
    std::vector<AuthClientInfo> clientsInfo;
    int32_t ret = proxy.OnClientStatusChanged(clientsInfo);
    EXPECT_EQ(ret, NULL_OBJECT);
}

// SendRequest 失败: 应返回错误码
HWTEST_F(AuthProviderCallbackProxyTest, OnClientStatusChangedSendRequestFail004, TestSize.Level0)
{
    auto remote = CreateRemoteObject();
    EXPECT_CALL(*remote, SendRequest(_, _, _, _)).WillOnce(Return(-1));
    AuthProviderCallbackProxy proxy(remote);
    std::vector<AuthClientInfo> clientsInfo;
    int32_t ret = proxy.OnClientStatusChanged(clientsInfo);
    EXPECT_NE(ret, SUCCESS);
}
#endif // SECURITY_GUARD_AUTH_EVENT_ENABLE

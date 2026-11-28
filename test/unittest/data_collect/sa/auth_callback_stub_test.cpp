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
#include "auth_event.h"
#include "auth_event_callback_stub.h"
#include "auth_provider_callback_stub.h"
#include "auth_result.h"
#include "auth_result_callback_stub.h"
#include "message_parcel.h"
#undef private
#undef protected

#ifdef SECURITY_GUARD_AUTH_EVENT_ENABLE
using namespace testing;
using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::Security;
using namespace OHOS::Security::SecurityGuard;

namespace {
// 测试用 mock 实现: 继承 stub 并实现纯虚方法, 记录调用
class MockAuthEventCallbackStub : public AuthEventCallbackStub {
public:
    int32_t OnAuthEvent(const AuthEvent &event, int64_t seqnum) override
    {
        lastSeqnum = seqnum;
        lastEventId = event.GetEventId();
        return SUCCESS;
    }
    int64_t lastSeqnum {0};
    int64_t lastEventId {0};
};

class MockAuthProviderCallbackStub : public AuthProviderCallbackStub {
public:
    int32_t OnClientStatusChanged(const std::vector<AuthClientInfo> &clientsInfo) override
    {
        receivedCount = static_cast<int32_t>(clientsInfo.size());
        return SUCCESS;
    }
    int32_t receivedCount {-1};
};

class MockAuthResultCallbackStub : public AuthResultCallbackStub {
public:
    int32_t OnAuthResult(const AuthResult &result) override
    {
        receivedStrategy = result.GetMergedAuthStrategy();
        return SUCCESS;
    }
    AuthStrategy receivedStrategy {AuthStrategy::ALLOW};
};

class AuthCallbackStubTest : public testing::Test {
public:
    static void SetUpTestCase() {}
    static void TearDownTestCase() {}
    void SetUp() override {}
    void TearDown() override {}
};
}

// ===================== AuthEventCallbackStub =====================

HWTEST_F(AuthCallbackStubTest, OnAuthEventDescriptorMismatch001, TestSize.Level0)
{
    MockAuthEventCallbackStub stub;
    MessageParcel data;
    data.WriteInterfaceToken(u"wrong.descriptor");
    MessageParcel reply;
    MessageOption option;
    int32_t ret = stub.OnRemoteRequest(IAuthEventCallback::CMD_ON_AUTH_EVENT, data, reply, option);
    EXPECT_EQ(ret, NO_PERMISSION);
}

HWTEST_F(AuthCallbackStubTest, OnAuthEventValid001, TestSize.Level0)
{
    MockAuthEventCallbackStub stub;
    MessageParcel data;
    data.WriteInterfaceToken(AuthEventCallbackStub::GetDescriptor());
    AuthEvent event(1001, "content");
    event.Marshalling(data);
    data.WriteInt64(12345);
    MessageParcel reply;
    MessageOption option;
    int32_t ret = stub.OnRemoteRequest(IAuthEventCallback::CMD_ON_AUTH_EVENT, data, reply, option);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_EQ(stub.lastEventId, 1001);
    EXPECT_EQ(stub.lastSeqnum, 12345);
}

HWTEST_F(AuthCallbackStubTest, OnAuthEventNullEvent002, TestSize.Level0)
{
    MockAuthEventCallbackStub stub;
    MessageParcel data;
    data.WriteInterfaceToken(AuthEventCallbackStub::GetDescriptor());
    // 不写入 AuthEvent → ReadParcelable 返回 null
    MessageParcel reply;
    MessageOption option;
    int32_t ret = stub.OnRemoteRequest(IAuthEventCallback::CMD_ON_AUTH_EVENT, data, reply, option);
    EXPECT_EQ(ret, BAD_PARAM);
}

HWTEST_F(AuthCallbackStubTest, OnAuthEventMissingSeqnum003, TestSize.Level0)
{
    MockAuthEventCallbackStub stub;
    MessageParcel data;
    data.WriteInterfaceToken(AuthEventCallbackStub::GetDescriptor());
    AuthEvent event(1002, "content");
    event.Marshalling(data);
    // 不写入 seqnum → ReadInt64 失败
    MessageParcel reply;
    MessageOption option;
    int32_t ret = stub.OnRemoteRequest(IAuthEventCallback::CMD_ON_AUTH_EVENT, data, reply, option);
    EXPECT_EQ(ret, BAD_PARAM);
}

HWTEST_F(AuthCallbackStubTest, OnAuthEventUnknownCode004, TestSize.Level0)
{
    MockAuthEventCallbackStub stub;
    MessageParcel data;
    data.WriteInterfaceToken(AuthEventCallbackStub::GetDescriptor());
    MessageParcel reply;
    MessageOption option;
    // 未知 code → IPCObjectStub::OnRemoteRequest
    int32_t ret = stub.OnRemoteRequest(0xFFFFFFFF, data, reply, option);
    SUCCEED();  // 不崩溃即通过
}

// ===================== AuthProviderCallbackStub =====================

HWTEST_F(AuthCallbackStubTest, OnClientStatusDescriptorMismatch001, TestSize.Level0)
{
    MockAuthProviderCallbackStub stub;
    MessageParcel data;
    data.WriteInterfaceToken(u"wrong.descriptor");
    MessageParcel reply;
    MessageOption option;
    int32_t ret = stub.OnRemoteRequest(IAuthProviderCallback::CMD_ON_CLIENT_STATUS_CHANGED, data, reply, option);
    EXPECT_EQ(ret, NO_PERMISSION);
}

HWTEST_F(AuthCallbackStubTest, OnClientStatusValid001, TestSize.Level0)
{
    MockAuthProviderCallbackStub stub;
    MessageParcel data;
    data.WriteInterfaceToken(AuthProviderCallbackStub::GetDescriptor());
    data.WriteInt32(2);  // size=2
    AuthClientInfo info1;
    info1.SetClientId("client1");
    info1.Marshalling(data);
    AuthClientInfo info2;
    info2.SetClientId("client2");
    info2.Marshalling(data);
    MessageParcel reply;
    MessageOption option;
    int32_t ret = stub.OnRemoteRequest(IAuthProviderCallback::CMD_ON_CLIENT_STATUS_CHANGED, data, reply, option);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_EQ(stub.receivedCount, 2);
}

HWTEST_F(AuthCallbackStubTest, OnClientStatusEmpty002, TestSize.Level0)
{
    MockAuthProviderCallbackStub stub;
    MessageParcel data;
    data.WriteInterfaceToken(AuthProviderCallbackStub::GetDescriptor());
    data.WriteInt32(0);  // size=0
    MessageParcel reply;
    MessageOption option;
    int32_t ret = stub.OnRemoteRequest(IAuthProviderCallback::CMD_ON_CLIENT_STATUS_CHANGED, data, reply, option);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_EQ(stub.receivedCount, 0);
}

HWTEST_F(AuthCallbackStubTest, OnClientStatusMissingSize003, TestSize.Level0)
{
    MockAuthProviderCallbackStub stub;
    MessageParcel data;
    data.WriteInterfaceToken(AuthProviderCallbackStub::GetDescriptor());
    // 不写 size → ReadInt32 失败
    MessageParcel reply;
    MessageOption option;
    int32_t ret = stub.OnRemoteRequest(IAuthProviderCallback::CMD_ON_CLIENT_STATUS_CHANGED, data, reply, option);
    EXPECT_EQ(ret, BAD_PARAM);
}

HWTEST_F(AuthCallbackStubTest, OnClientStatusNegativeSize004, TestSize.Level0)
{
    MockAuthProviderCallbackStub stub;
    MessageParcel data;
    data.WriteInterfaceToken(AuthProviderCallbackStub::GetDescriptor());
    data.WriteInt32(-1);  // size=-1 → 无效
    MessageParcel reply;
    MessageOption option;
    int32_t ret = stub.OnRemoteRequest(IAuthProviderCallback::CMD_ON_CLIENT_STATUS_CHANGED, data, reply, option);
    EXPECT_EQ(ret, BAD_PARAM);
}

HWTEST_F(AuthCallbackStubTest, OnClientStatusUnknownCode005, TestSize.Level0)
{
    MockAuthProviderCallbackStub stub;
    MessageParcel data;
    data.WriteInterfaceToken(AuthProviderCallbackStub::GetDescriptor());
    MessageParcel reply;
    MessageOption option;
    int32_t ret = stub.OnRemoteRequest(0xFFFFFFFF, data, reply, option);
    SUCCEED();
}

// ===================== AuthResultCallbackStub =====================

HWTEST_F(AuthCallbackStubTest, OnAuthResultDescriptorMismatch001, TestSize.Level0)
{
    MockAuthResultCallbackStub stub;
    MessageParcel data;
    data.WriteInterfaceToken(u"wrong.descriptor");
    MessageParcel reply;
    MessageOption option;
    int32_t ret = stub.OnRemoteRequest(IAuthResultCallback::CMD_ON_AUTH_RESULT, data, reply, option);
    EXPECT_EQ(ret, NO_PERMISSION);
}

HWTEST_F(AuthCallbackStubTest, OnAuthResultValid001, TestSize.Level0)
{
    MockAuthResultCallbackStub stub;
    MessageParcel data;
    data.WriteInterfaceToken(AuthResultCallbackStub::GetDescriptor());
    AuthResult result;
    result.SetMergedAuthStrategy(AuthStrategy::DENY);
    result.Marshalling(data);
    MessageParcel reply;
    MessageOption option;
    int32_t ret = stub.OnRemoteRequest(IAuthResultCallback::CMD_ON_AUTH_RESULT, data, reply, option);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_EQ(stub.receivedStrategy, AuthStrategy::DENY);
}

HWTEST_F(AuthCallbackStubTest, OnAuthResultNull002, TestSize.Level0)
{
    MockAuthResultCallbackStub stub;
    MessageParcel data;
    data.WriteInterfaceToken(AuthResultCallbackStub::GetDescriptor());
    // 不写 AuthResult → ReadParcelable 返回 null
    MessageParcel reply;
    MessageOption option;
    int32_t ret = stub.OnRemoteRequest(IAuthResultCallback::CMD_ON_AUTH_RESULT, data, reply, option);
    EXPECT_EQ(ret, BAD_PARAM);
}

HWTEST_F(AuthCallbackStubTest, OnAuthResultUnknownCode003, TestSize.Level0)
{
    MockAuthResultCallbackStub stub;
    MessageParcel data;
    data.WriteInterfaceToken(AuthResultCallbackStub::GetDescriptor());
    MessageParcel reply;
    MessageOption option;
    int32_t ret = stub.OnRemoteRequest(0xFFFFFFFF, data, reply, option);
    SUCCEED();
}

#endif // SECURITY_GUARD_AUTH_EVENT_ENABLE

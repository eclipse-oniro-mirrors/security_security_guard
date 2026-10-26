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
#include "auth_event.h"
#include "auth_event_callback_proxy.h"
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
class AuthEventCallbackProxyTest : public testing::Test {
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

// 正常路径: WriteInterfaceToken + WriteParcelable + WriteInt64 + SendRequest 全部成功
HWTEST_F(AuthEventCallbackProxyTest, OnAuthEvent001, TestSize.Level0)
{
    auto remote = CreateRemoteObject();
    EXPECT_CALL(*remote, SendRequest(_, _, _, _)).WillOnce(Return(SUCCESS));
    AuthEventCallbackProxy proxy(remote);
    AuthEvent event(1001, "content");
    int32_t ret = proxy.OnAuthEvent(event, 12345);
    EXPECT_EQ(ret, SUCCESS);
}

// remote 为 null: 应返回 NULL_OBJECT
HWTEST_F(AuthEventCallbackProxyTest, OnAuthEventNullRemote002, TestSize.Level0)
{
    AuthEventCallbackProxy proxy(nullptr);
    AuthEvent event(1001, "content");
    int32_t ret = proxy.OnAuthEvent(event, 12345);
    EXPECT_EQ(ret, NULL_OBJECT);
}

// SendRequest 失败: 应返回错误码
HWTEST_F(AuthEventCallbackProxyTest, OnAuthEventSendRequestFail003, TestSize.Level0)
{
    auto remote = CreateRemoteObject();
    EXPECT_CALL(*remote, SendRequest(_, _, _, _)).WillOnce(Return(-1));
    AuthEventCallbackProxy proxy(remote);
    AuthEvent event(1001, "content");
    int32_t ret = proxy.OnAuthEvent(event, 12345);
    EXPECT_NE(ret, SUCCESS);
}
#endif // SECURITY_GUARD_AUTH_EVENT_ENABLE

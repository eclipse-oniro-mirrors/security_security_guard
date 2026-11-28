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
#include "system_ability_definition.h"
#define private public
#define protected public
#include "accesstoken_kit.h"
#include "auth_event_session_service.h"
#include "auth_event_subscribe_manager.h"
#include "auth_strategy.h"
#include "config_data_manager.h"
#include "data_collect_manager_service.h"
#include "ipc_skeleton.h"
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
constexpr int32_t TEST_DEFAULT_TIMEOUT_MS = 400;

class AuthEventSessionServiceTest : public testing::Test {
public:
    static void SetUpTestCase() {}
    static void TearDownTestCase() {}
    void SetUp() override
    {
        auto &manager = AuthEventSubscribeManager::GetInstance();
        std::lock_guard<ffrt::mutex> lock(manager.mutex_);
        manager.sessions_.clear();
        manager.authResults_.clear();
        manager.allowedUids_.clear();
    }
    void TearDown() override
    {
        // 清理 mock expectations
        auto tokenKit = Security::AccessToken::AccessTokenKit::GetInterface();
        if (tokenKit != nullptr) {
            testing::Mock::VerifyAndClearExpectations(tokenKit.get());
        }
    }
};

sptr<MockRemoteObject> CreateRemoteObject()
{
    auto obj = sptr<MockRemoteObject>(new (std::nothrow) MockRemoteObject());
    if (obj != nullptr) {
        ON_CALL(*obj, AddDeathRecipient(_)).WillByDefault(Return(true));
        ON_CALL(*obj, RemoveDeathRecipient(_)).WillByDefault(Return(true));
    }
    return obj;
}

// 设置 mock 让 IsCallerAllowed 返回 SUCCESS（TOKEN_NATIVE + uid 在 allowedUids_ 中）
void SetupCallerAllowed()
{
    auto tokenKit = Security::AccessToken::AccessTokenKit::GetInterface();
    EXPECT_CALL(*tokenKit, GetTokenTypeFlag(_))
        .WillRepeatedly(Return(Security::AccessToken::TOKEN_NATIVE));
    // 把测试进程 uid 加入 allowedUids_
    int32_t testUid = static_cast<int32_t>(IPCSkeleton::GetCallingUid());
    auto &manager = AuthEventSubscribeManager::GetInstance();
    manager.allowedUids_.push_back(testUid);
}

// 经管理器创建会话（pid 与测试进程匹配，使 GetCallingPid == pid_ 检查通过）
AuthEventSessionService *CreateManagedSession(const sptr<IRemoteObject> &cb)
{
    auto &manager = AuthEventSubscribeManager::GetInstance();
    sptr<IRemoteObject> sessionRemote = nullptr;
    CreateClientParams params;
    params.callerPid = IPCSkeleton::GetCallingPid();
    params.callerUid = static_cast<int32_t>(IPCSkeleton::GetCallingUid());
    params.timeoutAllowFlag = 1;
    params.defaultTimeoutMs = TEST_DEFAULT_TIMEOUT_MS;
    params.callback = cb;
    manager.CreateAuthEventClient(params, sessionRemote);
    return static_cast<AuthEventSessionService *>(sessionRemote.GetRefPtr());
}
}

// ============== Subscribe ==============

// IsCallerAllowed 失败（默认 TOKEN_INVALID → NO_PERMISSION）
HWTEST_F(AuthEventSessionServiceTest, SubscribeNotAllowed001, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    auto *session = CreateManagedSession(cb);
    ASSERT_NE(session, nullptr);
    ErrCode ret = session->Subscribe(1001);
    EXPECT_EQ(ret, NO_PERMISSION);
}

// session invalid → BAD_PARAM
HWTEST_F(AuthEventSessionServiceTest, SubscribeSessionInvalid002, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    auto *session = CreateManagedSession(cb);
    ASSERT_NE(session, nullptr);
    SetupCallerAllowed();
    session->MarkInvalid();
    ErrCode ret = session->Subscribe(1002);
    EXPECT_EQ(ret, BAD_PARAM);
}

// not belong to caller → BAD_PARAM（pid 不匹配）
HWTEST_F(AuthEventSessionServiceTest, SubscribeNotBelongToCaller003, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    // 构造 pid 与当前进程不同的 session
    auto &manager = AuthEventSubscribeManager::GetInstance();
    sptr<IRemoteObject> sessionRemote = nullptr;
    CreateClientParams params;
    params.callerPid = 99999;  // 不同 pid
    params.callerUid = 99999;
    params.timeoutAllowFlag = 1;
    params.defaultTimeoutMs = TEST_DEFAULT_TIMEOUT_MS;
    params.callback = cb;
    manager.CreateAuthEventClient(params, sessionRemote);
    auto *session = static_cast<AuthEventSessionService *>(sessionRemote.GetRefPtr());
    ASSERT_NE(session, nullptr);
    SetupCallerAllowed();
    ErrCode ret = session->Subscribe(1003);
    EXPECT_EQ(ret, BAD_PARAM);
}

// GetEventConfig 失败 → BAD_PARAM
HWTEST_F(AuthEventSessionServiceTest, SubscribeGetConfigFail004, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    auto *session = CreateManagedSession(cb);
    ASSERT_NE(session, nullptr);
    SetupCallerAllowed();
    EXPECT_CALL(ConfigDataManager::GetInstance(), GetEventConfig(_, _))
        .WillOnce(Return(false));
    ErrCode ret = session->Subscribe(1004);
    EXPECT_EQ(ret, BAD_PARAM);
}

// happy path → SUCCESS
// 修复: 默认 EventCfg 的 serviceId 为空 → L77 返回 BAD_PARAM，原断言 SUCCESS 错误。
// 正确做法: 给 config.serviceId 设非空值，让 L77 通过、L81 SubscribeAuthEvent 成功路径被真正覆盖。
HWTEST_F(AuthEventSessionServiceTest, SubscribeSuccess005, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    auto *session = CreateManagedSession(cb);
    ASSERT_NE(session, nullptr);
    SetupCallerAllowed();
    EventCfg config;
    config.serviceId = "svc_subscribe_ut";  // 非空 serviceId → L77 通过 → L81 成功
    EXPECT_CALL(ConfigDataManager::GetInstance(), GetEventConfig(_, _))
        .WillOnce(DoAll(SetArgReferee<1>(config), Return(true)));
    ErrCode ret = session->Subscribe(1005);
    EXPECT_EQ(ret, SUCCESS);
}

// ============== Unsubscribe 补充分支 ==============

// session invalid → BAD_PARAM（补 B1 分支）
HWTEST_F(AuthEventSessionServiceTest, UnsubscribeSessionInvalid003, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    auto *session = CreateManagedSession(cb);
    ASSERT_NE(session, nullptr);
    SetupCallerAllowed();
    session->MarkInvalid();
    ErrCode ret = session->Unsubscribe(1007);
    EXPECT_EQ(ret, BAD_PARAM);
}

// not belong to caller → BAD_PARAM（补 C1 分支，pid 不匹配）
HWTEST_F(AuthEventSessionServiceTest, UnsubscribeNotBelongToCaller004, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    auto &manager = AuthEventSubscribeManager::GetInstance();
    sptr<IRemoteObject> sessionRemote = nullptr;
    CreateClientParams params;
    params.callerPid = 99999;  // 不同 pid
    params.callerUid = 99999;
    params.timeoutAllowFlag = 1;
    params.defaultTimeoutMs = TEST_DEFAULT_TIMEOUT_MS;
    params.callback = cb;
    manager.CreateAuthEventClient(params, sessionRemote);
    auto *session = static_cast<AuthEventSessionService *>(sessionRemote.GetRefPtr());
    ASSERT_NE(session, nullptr);
    SetupCallerAllowed();
    ErrCode ret = session->Unsubscribe(1008);
    EXPECT_EQ(ret, BAD_PARAM);
}

// ============== SetAuthResult 补充分支 ==============

// allowed + valid + pid 匹配 + GetEventConfig true + allowFlag=true → ALLOW（补 B2/C2/D2/E1）
HWTEST_F(AuthEventSessionServiceTest, SetAuthResultAllowSuccess003, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    auto *session = CreateManagedSession(cb);
    ASSERT_NE(session, nullptr);
    SetupCallerAllowed();
    EventCfg config;
    config.serviceId = "svc_setauth_ut";
    EXPECT_CALL(ConfigDataManager::GetInstance(), GetEventConfig(_, _))
        .WillOnce(DoAll(SetArgReferee<1>(config), Return(true)));
    AuthEvent event(1009);
    ErrCode ret = session->SetAuthResult(event, true);  // allowFlag=true → ALLOW
    EXPECT_EQ(ret, SUCCESS);
}

// not belong to caller → BAD_PARAM（补 C1 分支）
HWTEST_F(AuthEventSessionServiceTest, SetAuthResultNotBelongToCaller004, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    auto &manager = AuthEventSubscribeManager::GetInstance();
    sptr<IRemoteObject> sessionRemote = nullptr;
    CreateClientParams params;
    params.callerPid = 99999;  // 不同 pid
    params.callerUid = 99999;
    params.timeoutAllowFlag = 1;
    params.defaultTimeoutMs = TEST_DEFAULT_TIMEOUT_MS;
    params.callback = cb;
    manager.CreateAuthEventClient(params, sessionRemote);
    auto *session = static_cast<AuthEventSessionService *>(sessionRemote.GetRefPtr());
    ASSERT_NE(session, nullptr);
    SetupCallerAllowed();
    AuthEvent event(1010);
    ErrCode ret = session->SetAuthResult(event, true);
    EXPECT_EQ(ret, BAD_PARAM);
}

// GetEventConfig false → BAD_PARAM（补 D1 分支）
HWTEST_F(AuthEventSessionServiceTest, SetAuthResultGetConfigFail005, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    auto *session = CreateManagedSession(cb);
    ASSERT_NE(session, nullptr);
    SetupCallerAllowed();
    EXPECT_CALL(ConfigDataManager::GetInstance(), GetEventConfig(_, _))
        .WillOnce(Return(false));
    AuthEvent event(1011);
    ErrCode ret = session->SetAuthResult(event, true);
    EXPECT_EQ(ret, BAD_PARAM);
}

// allowFlag=false → DENY（补 E2 分支）
HWTEST_F(AuthEventSessionServiceTest, SetAuthResultDenyFlag006, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    auto *session = CreateManagedSession(cb);
    ASSERT_NE(session, nullptr);
    SetupCallerAllowed();
    EventCfg config;
    config.serviceId = "svc_setauth_deny_ut";
    EXPECT_CALL(ConfigDataManager::GetInstance(), GetEventConfig(_, _))
        .WillOnce(DoAll(SetArgReferee<1>(config), Return(true)));
    AuthEvent event(1012);
    ErrCode ret = session->SetAuthResult(event, false);  // allowFlag=false → DENY
    EXPECT_EQ(ret, SUCCESS);
}

// ============== Destroy 补充分支 ==============

// not belong to caller → BAD_PARAM（补 B1 分支）
HWTEST_F(AuthEventSessionServiceTest, DestroyNotBelongToCaller003, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    auto &manager = AuthEventSubscribeManager::GetInstance();
    sptr<IRemoteObject> sessionRemote = nullptr;
    CreateClientParams params;
    params.callerPid = 99999;  // 不同 pid
    params.callerUid = 99999;
    params.timeoutAllowFlag = 1;
    params.defaultTimeoutMs = TEST_DEFAULT_TIMEOUT_MS;
    params.callback = cb;
    manager.CreateAuthEventClient(params, sessionRemote);
    auto *session = static_cast<AuthEventSessionService *>(sessionRemote.GetRefPtr());
    ASSERT_NE(session, nullptr);
    SetupCallerAllowed();
    ErrCode ret = session->Destroy();
    EXPECT_EQ(ret, BAD_PARAM);
}

// ============== Unsubscribe ==============

HWTEST_F(AuthEventSessionServiceTest, UnsubscribeNotAllowed001, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    auto *session = CreateManagedSession(cb);
    ASSERT_NE(session, nullptr);
    ErrCode ret = session->Unsubscribe(1001);
    EXPECT_EQ(ret, NO_PERMISSION);
}

HWTEST_F(AuthEventSessionServiceTest, UnsubscribeSuccess002, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    auto *session = CreateManagedSession(cb);
    ASSERT_NE(session, nullptr);
    SetupCallerAllowed();
    EventCfg config;
    EXPECT_CALL(ConfigDataManager::GetInstance(), GetEventConfig(_, _))
        .WillOnce(DoAll(SetArgReferee<1>(config), Return(true)));
    session->Subscribe(1006);
    ErrCode ret = session->Unsubscribe(1006);
    EXPECT_EQ(ret, SUCCESS);
}

// ============== SetAuthResult ==============

HWTEST_F(AuthEventSessionServiceTest, SetAuthResultNotAllowed001, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    auto *session = CreateManagedSession(cb);
    ASSERT_NE(session, nullptr);
    AuthEvent event(1001);
    ErrCode ret = session->SetAuthResult(event, true);
    EXPECT_EQ(ret, NO_PERMISSION);
}

HWTEST_F(AuthEventSessionServiceTest, SetAuthResultSessionInvalid002, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    auto *session = CreateManagedSession(cb);
    ASSERT_NE(session, nullptr);
    SetupCallerAllowed();
    session->MarkInvalid();
    AuthEvent event(1002);
    ErrCode ret = session->SetAuthResult(event, true);
    EXPECT_EQ(ret, BAD_PARAM);
}

// ============== Destroy ==============

HWTEST_F(AuthEventSessionServiceTest, DestroyNotAllowed001, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    auto *session = CreateManagedSession(cb);
    ASSERT_NE(session, nullptr);
    ErrCode ret = session->Destroy();
    EXPECT_EQ(ret, NO_PERMISSION);
}

HWTEST_F(AuthEventSessionServiceTest, DestroySuccess002, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    auto *session = CreateManagedSession(cb);
    ASSERT_NE(session, nullptr);
    SetupCallerAllowed();
    ErrCode ret = session->Destroy();
    EXPECT_EQ(ret, SUCCESS);
}

// ============== AuthEventSessionDeathRecipient ==============

HWTEST_F(AuthEventSessionServiceTest, DeathRecipientPromoteFail001, TestSize.Level0)
{
    wptr<AuthEventSessionService> wp = nullptr;
    auto recipient = new AuthEventSessionDeathRecipient(wp);
    wptr<IRemoteObject> remote = nullptr;
    recipient->OnRemoteDied(remote);  // promote 失败 → 直接返回
    delete recipient;
    SUCCEED();
}

HWTEST_F(AuthEventSessionServiceTest, DeathRecipientValid001, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    auto *session = CreateManagedSession(cb);
    ASSERT_NE(session, nullptr);
    wptr<AuthEventSessionService> wp = session;
    auto recipient = new AuthEventSessionDeathRecipient(wp);
    wptr<IRemoteObject> remote = cb;
    recipient->OnRemoteDied(remote);
    delete recipient;
    SUCCEED();
}

#endif // SECURITY_GUARD_AUTH_EVENT_ENABLE

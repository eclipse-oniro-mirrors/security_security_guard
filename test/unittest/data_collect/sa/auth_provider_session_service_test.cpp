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
#include "accesstoken_kit.h"
#include "auth_coordinator.h"
#include "auth_event_info.h"
#include "auth_provider_session_service.h"
#include "config_data_manager.h"
#include "data_collect_manager_service.h"
#include "ipc_skeleton.h"
#undef private
#undef protected

#ifdef SECURITY_GUARD_AUTH_EVENT_ENABLE
using namespace testing;
using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::Security;
using namespace OHOS::Security::SecurityGuard;

namespace {
// token mock 是进程级单例，跨用例共享：先清掉其他用例/测试套遗留的期望，
// 否则本用例"未显式 mock"的调用可能命中不可预测的历史返回值
inline void ClearTokenKitExpectations()
{
    testing::Mock::VerifyAndClearExpectations(
        Security::AccessToken::AccessTokenKit::GetInterface().get());
    testing::Mock::VerifyAndClearExpectations(
        Security::AccessToken::TokenIdKit::GetInterface().get());
}

// 建立确定性默认行为：权限默认放行 + 默认 HAP 系统应用。
// IsProviderAllowed(权限→系统应用) 校验入口在用例未显式 mock 时一律返回"允许"，
// 不再依赖 gMock 零值默认(TOKEN_HAP=0/PERMISSION_GRANTED=0)或其他测试套遗留的期望。
// 需要拒绝/特殊 token 类型的用例自行 EXPECT_CALL 覆盖。
inline void SetTokenKitDefaultAllowed()
{
    ON_CALL(*Security::AccessToken::AccessTokenKit::GetInterface(), VerifyAccessToken(_, _))
        .WillByDefault(Return(Security::AccessToken::PERMISSION_GRANTED));
    ON_CALL(*Security::AccessToken::AccessTokenKit::GetInterface(), GetTokenTypeFlag(_))
        .WillByDefault(Return(Security::AccessToken::TOKEN_HAP));
    ON_CALL(*Security::AccessToken::TokenIdKit::GetInterface(), IsSystemAppByFullTokenID(_))
        .WillByDefault(Return(true));
}

class AuthProviderSessionServiceTest : public testing::Test {
public:
    static void SetUpTestCase() {}
    static void TearDownTestCase() {}
    void SetUp() override
    {
        auto &coordinator = AuthCoordinator::GetInstance();
        std::lock_guard<ffrt::mutex> lock(coordinator.mutex_);
        coordinator.providerSessions_.clear();
        for (auto &shard : coordinator.seqnumShards_) {
            shard.seqnumToCtx.clear();
        }
        ClearTokenKitExpectations();
        SetTokenKitDefaultAllowed();
    }
    void TearDown() override
    {
        // 兜底清理本用例期望（ASSERT 提前退出时也执行），避免污染后续用例
        ClearTokenKitExpectations();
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
}

HWTEST_F(AuthProviderSessionServiceTest, Construct001, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    AuthProviderSessionService provider(7000, 7000, "test_svc", cb);
    EXPECT_EQ(provider.GetPid(), 7000);
    EXPECT_EQ(provider.GetUid(), 7000);
    EXPECT_EQ(provider.GetServiceId(), "test_svc");
    EXPECT_TRUE(provider.IsValid());
}

HWTEST_F(AuthProviderSessionServiceTest, MarkInvalid001, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    AuthProviderSessionService provider(7001, 7001, "svc", cb);
    provider.MarkInvalid();
    EXPECT_FALSE(provider.IsValid());
}

HWTEST_F(AuthProviderSessionServiceTest, RequestAuthResultInvalidProvider001, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    AuthProviderSessionService provider(7002, 7002, "svc", cb);
    provider.MarkInvalid();

    // 权限不在此热路径校验（已收敛到创建入口），无效会话直接 BAD_PARAM，无 token 依赖
    AuthEventInfo event(3001, "v1", "content");
    ErrCode ret = provider.RequestAuthResult(event, nullptr);
    EXPECT_EQ(ret, BAD_PARAM);
}

HWTEST_F(AuthProviderSessionServiceTest, DestroyAfterInvalid001, TestSize.Level0)
{
    auto &coordinator = AuthCoordinator::GetInstance();
    auto cb = CreateRemoteObject();
    sptr<IRemoteObject> providerRemote = nullptr;
    coordinator.CreateAuthProvider(7003, 7003, cb, "svc", providerRemote);
    auto *provider = static_cast<AuthProviderSessionService *>(providerRemote.GetRefPtr());
    ASSERT_NE(provider, nullptr);

    coordinator.DestroyAuthProvider(provider);
    EXPECT_FALSE(provider->IsValid());

    coordinator.DestroyAuthProvider(provider);
}

// ============== RequestAuthResult 补充分支 ==============
// 入口层 AuthProviderSessionService::RequestAuthResult: IsValid → pid 校验 → 转发
// （权限/系统应用校验收敛到 CreateAuthProvider 创建入口，热路径不重复，见 RequestAuthResult 注释）

// 权限不再逐调用重查：即使 token 权限为 DENIED（ON_CALL 覆盖默认放行），有效会话 +
// pid 匹配的请求仍正常受理——权限门在会话创建时已过，安全由内核 pid 绑定保证
HWTEST_F(AuthProviderSessionServiceTest, RequestAuthResultPermissionNotRechecked001, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    auto &coordinator = AuthCoordinator::GetInstance();
    sptr<IRemoteObject> providerRemote = nullptr;
    int32_t ret = coordinator.CreateAuthProvider(IPCSkeleton::GetCallingPid(),
        IPCSkeleton::GetCallingUid(), cb, "svc_no_recheck", providerRemote);
    ASSERT_EQ(ret, SUCCESS);
    auto *provider = static_cast<AuthProviderSessionService *>(providerRemote.GetRefPtr());
    ASSERT_NE(provider, nullptr);
    // ON_CALL（非 EXPECT_CALL）：无论是否被调用都不判失败，被调用则返回 DENIED
    ON_CALL(*Security::AccessToken::AccessTokenKit::GetInterface(), VerifyAccessToken(_, _))
        .WillByDefault(Return(Security::AccessToken::PERMISSION_DENIED));

    AuthEventInfo event(7100, "v1", "content");
    // 事件归属校验桩：事件 7100 配置归属本 provider（"svc_no_recheck"）——归属不符会被
    // fail-closed 拒绝（BAD_PARAM）；本用例聚焦"权限不重查"语义，非归属校验
    EventCfg cfg {};
    cfg.serviceId = "svc_no_recheck";
    EXPECT_CALL(ConfigDataManager::GetInstance(), GetEventConfig(event.GetEventId(), _))
        .WillOnce(DoAll(SetArgReferee<1>(cfg), Return(true)));
    ErrCode reqRet = provider->RequestAuthResult(event, nullptr);
    EXPECT_EQ(reqRet, SUCCESS);
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    coordinator.DestroyAuthProvider(provider);
}

// IsValid 通过 + pid 不匹配 → BAD_PARAM（会话归属绑定仍生效，权限校验移除不影响）
HWTEST_F(AuthProviderSessionServiceTest, RequestAuthResultPidMismatch002, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    // 构造 pid 与测试进程不同的 provider（99999 != IPCSkeleton::GetCallingPid()）
    AuthProviderSessionService provider(99999, 99999, "svc_pid_mismatch", cb);
    AuthEventInfo event(7101, "v1", "content");
    ErrCode ret = provider.RequestAuthResult(event, nullptr);
    EXPECT_EQ(ret, BAD_PARAM);
}

// IsValid 通过 + pid 匹配 + 无订阅 client → SUCCESS（覆盖成功路径）
HWTEST_F(AuthProviderSessionServiceTest, RequestAuthResultSuccess003, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    auto &coordinator = AuthCoordinator::GetInstance();
    sptr<IRemoteObject> providerRemote = nullptr;
    // CreateAuthProvider 用真实 IPCSkeleton::GetCallingPid()，保证 pid 匹配
    int32_t ret = coordinator.CreateAuthProvider(IPCSkeleton::GetCallingPid(),
        IPCSkeleton::GetCallingUid(), cb, "svc_req_success", providerRemote);
    ASSERT_EQ(ret, SUCCESS);
    auto *provider = static_cast<AuthProviderSessionService *>(providerRemote.GetRefPtr());
    ASSERT_NE(provider, nullptr);
    AuthEventInfo event(7102, "v1", "content");
    // 事件归属校验桩：事件 7102 配置归属本 provider（"svc_req_success"），见上用例注释
    EventCfg cfg {};
    cfg.serviceId = "svc_req_success";
    EXPECT_CALL(ConfigDataManager::GetInstance(), GetEventConfig(event.GetEventId(), _))
        .WillOnce(DoAll(SetArgReferee<1>(cfg), Return(true)));
    ErrCode reqRet = provider->RequestAuthResult(event, nullptr);
    EXPECT_EQ(reqRet, SUCCESS);
    // 等待 ffrt 异步任务完成（RequestAuthResult 内部 ffrt::submit）
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    coordinator.DestroyAuthProvider(provider);
}

// ============== Destroy 补充分支 ==============

// IsProviderAllowed 失败 → 返回 code
HWTEST_F(AuthProviderSessionServiceTest, DestroyNotAllowed001, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    AuthProviderSessionService provider(7200, 7200, "svc_destroy_not_allowed", cb);
    auto tokenKit = Security::AccessToken::AccessTokenKit::GetInterface();
    EXPECT_NE(tokenKit, nullptr);
    EXPECT_CALL(*tokenKit, VerifyAccessToken(_, _))
        .WillOnce(Return(Security::AccessToken::PERMISSION_DENIED));

    ErrCode ret = provider.Destroy();
    EXPECT_EQ(ret, NO_PERMISSION);
}

// IsProviderAllowed 通过 + pid 不匹配 → BAD_PARAM
HWTEST_F(AuthProviderSessionServiceTest, DestroyPidMismatch002, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    AuthProviderSessionService provider(99998, 99998, "svc_destroy_pid_mismatch", cb);
    auto tokenKit = Security::AccessToken::AccessTokenKit::GetInterface();
    ASSERT_NE(tokenKit, nullptr);
    EXPECT_CALL(*tokenKit, GetTokenTypeFlag(_))
        .WillOnce(Return(Security::AccessToken::TOKEN_NATIVE));
    ErrCode ret = provider.Destroy();
    EXPECT_EQ(ret, BAD_PARAM);
    testing::Mock::VerifyAndClearExpectations(tokenKit.get());
}

// IsProviderAllowed 通过 + pid 匹配 → SUCCESS（覆盖成功路径）
HWTEST_F(AuthProviderSessionServiceTest, DestroySuccess003, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    auto &coordinator = AuthCoordinator::GetInstance();
    sptr<IRemoteObject> providerRemote = nullptr;
    int32_t ret = coordinator.CreateAuthProvider(IPCSkeleton::GetCallingPid(),
        IPCSkeleton::GetCallingUid(), cb, "svc_destroy_success", providerRemote);
    ASSERT_EQ(ret, SUCCESS);
    auto *provider = static_cast<AuthProviderSessionService *>(providerRemote.GetRefPtr());
    ASSERT_NE(provider, nullptr);
    auto tokenKit = Security::AccessToken::AccessTokenKit::GetInterface();
    ASSERT_NE(tokenKit, nullptr);
    EXPECT_CALL(*tokenKit, GetTokenTypeFlag(_))
        .WillOnce(Return(Security::AccessToken::TOKEN_NATIVE));
    ErrCode destroyRet = provider->Destroy();
    EXPECT_EQ(destroyRet, SUCCESS);
    testing::Mock::VerifyAndClearExpectations(tokenKit.get());
}

#endif // SECURITY_GUARD_AUTH_EVENT_ENABLE

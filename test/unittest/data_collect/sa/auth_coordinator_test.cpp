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

#include <atomic>
#include <condition_variable>
#include <mutex>
#include <set>
#include <thread>
#include <vector>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "security_guard_define.h"
#define private public
#define protected public
#include "accesstoken_kit.h"
#include "auth_client_status.h"
#include "auth_coordinator.h"
#include "auth_event_subscribe_manager.h"
#include "auth_event_session_service.h"
#include "auth_provider_session_service.h"
#include "config_data_manager.h"
#include "data_collect_manager_service.h"
#include "i_auth_event_callback.h"
#include "i_auth_provider_callback.h"
#include "i_auth_result_callback.h"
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
// IsProviderAllowed(权限→系统应用)与 IsCallerAllowed(HAP 权限)两个校验入口，
// 用例未显式 mock 时一律返回"允许"，不再依赖 gMock 零值默认(TOKEN_HAP=0/PERMISSION_GRANTED=0)
// 或其他测试套遗留的期望。需要拒绝/特殊 token 类型的用例自行 EXPECT_CALL 覆盖。
inline void SetTokenKitDefaultAllowed()
{
    ON_CALL(*Security::AccessToken::AccessTokenKit::GetInterface(), VerifyAccessToken(_, _))
        .WillByDefault(Return(Security::AccessToken::PERMISSION_GRANTED));
    ON_CALL(*Security::AccessToken::AccessTokenKit::GetInterface(), GetTokenTypeFlag(_))
        .WillByDefault(Return(Security::AccessToken::TOKEN_HAP));
    ON_CALL(*Security::AccessToken::TokenIdKit::GetInterface(), IsSystemAppByFullTokenID(_))
        .WillByDefault(Return(true));
}

class AuthCoordinatorTest : public testing::Test {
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

        auto &manager = AuthEventSubscribeManager::GetInstance();
        std::lock_guard<ffrt::mutex> mlock(manager.mutex_);
        manager.sessions_.clear();
        manager.authResults_.clear();
        manager.allowedUids_.clear();
        // token mock 单例跨用例共享：清遗留期望 + 建立确定性默认(放行)
        ClearTokenKitExpectations();
        SetTokenKitDefaultAllowed();
        // config mock 单例跨用例共享：清遗留期望 + 建立确定性默认（事件存在且归属 "svc"，
        // 与受理路径用例的 provider serviceId 一致）；拒绝/不匹配类用例用 EXPECT_CALL 覆写
        testing::Mock::VerifyAndClearExpectations(&ConfigDataManager::GetInstance());
        ON_CALL(ConfigDataManager::GetInstance(), GetEventConfig(_, _))
            .WillByDefault([](int64_t eventId, EventCfg &cfg) {
                (void)eventId;
                cfg = EventCfg {};
                cfg.serviceId = "svc";
                return true;
            });
        // ffrt mock 全局超时开关复位，避免上个用例强制 timeout 泄漏到本用例
        ffrt::g_forceFutureTimeout.store(false, std::memory_order_release);
    }
    void TearDown() override
    {
        // 兜底清理：token mock 期望 + ffrt 超时开关（ASSERT 提前退出时也执行）
        ClearTokenKitExpectations();
        // config mock 期望归因到本用例（与 token mock 同款处理）
        testing::Mock::VerifyAndClearExpectations(&ConfigDataManager::GetInstance());
        ffrt::g_forceFutureTimeout.store(false, std::memory_order_release);
        // 单例集合持有 sptr（含 mock 远端对象）：在本用例内清空，使 mock 于当前用例析构。
        // gMock 仅在 mock 析构时校验期望；若留到下一用例 SetUp 清空才析构，期望校验
        // 延迟一个用例执行、失败归因错位（或拖到进程退出被泄漏检查吞掉）。
        // 与 SetUp 的清理互为冗余，双保险（析构无副作用，SetUp 本就要清）。
        {
            auto &coordinator = AuthCoordinator::GetInstance();
            std::lock_guard<ffrt::mutex> lock(coordinator.mutex_);
            coordinator.providerSessions_.clear();
        }
        {
            auto &manager = AuthEventSubscribeManager::GetInstance();
            std::lock_guard<ffrt::mutex> mlock(manager.mutex_);
            manager.sessions_.clear();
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
}

HWTEST_F(AuthCoordinatorTest, CreateProvider001, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    sptr<IRemoteObject> providerRemote = nullptr;
    auto &coordinator = AuthCoordinator::GetInstance();
    int32_t ret = coordinator.CreateAuthProvider(1000, 1000, cb, "test_service", providerRemote);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_NE(providerRemote, nullptr);
}

HWTEST_F(AuthCoordinatorTest, CreateProviderDuplicateCallback001, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    sptr<IRemoteObject> providerRemote = nullptr;
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.CreateAuthProvider(1000, 1000, cb, "test_service", providerRemote);
    sptr<IRemoteObject> providerRemote2 = nullptr;
    int32_t ret = coordinator.CreateAuthProvider(1001, 1001, cb, "test_service2", providerRemote2);
    EXPECT_EQ(ret, BAD_PARAM);
}

HWTEST_F(AuthCoordinatorTest, CreateProviderExceedProcessLimit001, TestSize.Level0)
{
    auto cb1 = CreateRemoteObject();
    auto cb2 = CreateRemoteObject();
    sptr<IRemoteObject> r1 = nullptr;
    sptr<IRemoteObject> r2 = nullptr;
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.CreateAuthProvider(2000, 2000, cb1, "svc1", r1);
    int32_t ret = coordinator.CreateAuthProvider(2000, 2000, cb2, "svc2", r2);
    EXPECT_EQ(ret, AUTH_PROVIDER_EXCEED_PROCESS_LIMIT);
}

HWTEST_F(AuthCoordinatorTest, DestroyProvider001, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    sptr<IRemoteObject> providerRemote = nullptr;
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.CreateAuthProvider(3000, 3000, cb, "svc", providerRemote);
    auto *provider = static_cast<AuthProviderSessionService *>(providerRemote.GetRefPtr());
    coordinator.DestroyAuthProvider(provider);
    EXPECT_FALSE(provider->IsValid());
}

HWTEST_F(AuthCoordinatorTest, DestroyProviderInvalid001, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    sptr<IRemoteObject> providerRemote = nullptr;
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.CreateAuthProvider(3010, 3010, cb, "svc", providerRemote);
    auto *provider = static_cast<AuthProviderSessionService *>(providerRemote.GetRefPtr());
    coordinator.DestroyAuthProvider(nullptr);  // null 入参应是无害早退
    EXPECT_TRUE(provider->IsValid());  // 既有会话不受影响
    {
        std::lock_guard<ffrt::mutex> lock(coordinator.mutex_);
        EXPECT_EQ(1u, coordinator.providerSessions_.size());
    }
}

HWTEST_F(AuthCoordinatorTest, RequestAuthResultNoClient001, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    sptr<IRemoteObject> providerRemote = nullptr;
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.CreateAuthProvider(4000, 4000, cb, "svc", providerRemote);
    auto *provider = static_cast<AuthProviderSessionService *>(providerRemote.GetRefPtr());

    AuthEventInfo event(1001, "v1", "content");
    int32_t ret = coordinator.RequestAuthResult(provider, event, nullptr);
    EXPECT_EQ(ret, SUCCESS);
}

HWTEST_F(AuthCoordinatorTest, CollectClientInfosBundleName001, TestSize.Level0)
{
    auto &manager = AuthEventSubscribeManager::GetInstance();
    auto &coordinator = AuthCoordinator::GetInstance();
    // 会话创建时缓存的调用方名，经 CollectClientInfos 原样带给 Provider 的 ClientInfo 列表
    auto cb = CreateRemoteObject();
    CreateClientParams params;
    params.callerPid = 4501;
    params.callerUid = 4501;
    params.timeoutAllowFlag = 1;
    params.defaultTimeoutMs = TEST_DEFAULT_TIMEOUT_MS;
    params.callback = cb;
    params.bundleName = "com.ut.coordinatorbundle";
    sptr<IRemoteObject> sessionRemote = nullptr;
    ASSERT_EQ(manager.CreateAuthEventClient(params, sessionRemote), SUCCESS);
    auto *session = static_cast<AuthEventSessionService *>(sessionRemote.GetRefPtr());
    ASSERT_NE(nullptr, session);
    constexpr int64_t eventId = 4501;
    {
        std::lock_guard<ffrt::mutex> lock(manager.mutex_);
        session->GetEventIds().insert(eventId);
        session->RegisterEventService(eventId, "svc-bundle-ut");
    }
    auto infos = coordinator.CollectClientInfos("svc-bundle-ut");
    ASSERT_EQ(1U, infos.size());
    EXPECT_EQ(session->GetClientId(), infos[0].GetClientId());
    EXPECT_EQ("com.ut.coordinatorbundle", infos[0].GetBundleName());
    // 未订阅该 serviceId 的会话不出现在其他 provider 的列表中
    EXPECT_EQ(0U, coordinator.CollectClientInfos("svc-other").size());
}

HWTEST_F(AuthCoordinatorTest, SetAuthResultNoRoutingContext001, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    sptr<IRemoteObject> sessionRemote = nullptr;
    auto &manager = AuthEventSubscribeManager::GetInstance();
    CreateClientParams params;
    params.callerPid = 5000;
    params.callerUid = 5000;
    params.timeoutAllowFlag = 1;
    params.defaultTimeoutMs = TEST_DEFAULT_TIMEOUT_MS;
    params.callback = cb;
    manager.CreateAuthEventClient(params, sessionRemote);
    auto *session = static_cast<AuthEventSessionService *>(sessionRemote.GetRefPtr());

    AuthEvent event(2001);
    int32_t ret = AuthCoordinator::GetInstance().SetAuthResult(session, event, AuthStrategy::ALLOW);
    EXPECT_EQ(ret, NOT_FOUND);
}

HWTEST_F(AuthCoordinatorTest, ProviderQuotaGlobalLimit001, TestSize.Level0)
{
    auto &coordinator = AuthCoordinator::GetInstance();
    for (size_t i = 0; i < MAX_AUTH_PROVIDER_SIZE; ++i) {
        auto cb = CreateRemoteObject();
        sptr<IRemoteObject> remote = nullptr;
        coordinator.CreateAuthProvider(static_cast<pid_t>(6000 + i), 6000, cb,
            "svc" + std::to_string(i), remote);
    }
    auto cb = CreateRemoteObject();
    sptr<IRemoteObject> remote = nullptr;
    int32_t ret = coordinator.CreateAuthProvider(6999, 6000, cb, "overflow", remote);
    EXPECT_EQ(ret, AUTH_PROVIDER_EXCEED_GLOBAL_LIMIT);
}

// ============== IsProviderAllowed (5 分支) ==============

HWTEST_F(AuthCoordinatorTest, IsProviderAllowedNativeToken001, TestSize.Level0)
{
    auto tokenKit = Security::AccessToken::AccessTokenKit::GetInterface();
    ASSERT_NE(tokenKit, nullptr);
    EXPECT_CALL(*tokenKit, GetTokenTypeFlag(_))
        .WillOnce(Return(Security::AccessToken::TOKEN_NATIVE));
    int32_t ret = AuthCoordinator::IsProviderAllowed();
    EXPECT_EQ(ret, SUCCESS);
    testing::Mock::VerifyAndClearExpectations(tokenKit.get());
}

HWTEST_F(AuthCoordinatorTest, IsProviderAllowedHapGranted002, TestSize.Level0)
{
    auto tokenKit = Security::AccessToken::AccessTokenKit::GetInterface();
    auto tokenIdKit = Security::AccessToken::TokenIdKit::GetInterface();
    ASSERT_NE(tokenKit, nullptr);
    ASSERT_NE(tokenIdKit, nullptr);
    EXPECT_CALL(*tokenKit, GetTokenTypeFlag(_))
        .WillOnce(Return(Security::AccessToken::TOKEN_HAP));
    EXPECT_CALL(*tokenKit, VerifyAccessToken(_, _))
        .WillOnce(Return(Security::AccessToken::PERMISSION_GRANTED));
    EXPECT_CALL(*tokenIdKit, IsSystemAppByFullTokenID(_))
        .WillOnce(Return(true));
    int32_t ret = AuthCoordinator::IsProviderAllowed();
    EXPECT_EQ(ret, SUCCESS);
    testing::Mock::VerifyAndClearExpectations(tokenKit.get());
    testing::Mock::VerifyAndClearExpectations(tokenIdKit.get());
}

HWTEST_F(AuthCoordinatorTest, IsProviderAllowedHapPermDenied003, TestSize.Level0)
{
    auto tokenKit = Security::AccessToken::AccessTokenKit::GetInterface();
    ASSERT_NE(tokenKit, nullptr);
    EXPECT_CALL(*tokenKit, VerifyAccessToken(_, _))
        .WillOnce(Return(Security::AccessToken::PERMISSION_DENIED));
    int32_t ret = AuthCoordinator::IsProviderAllowed();
    EXPECT_EQ(ret, NO_PERMISSION);
    testing::Mock::VerifyAndClearExpectations(tokenKit.get());
}

HWTEST_F(AuthCoordinatorTest, IsProviderAllowedHapNotSysApp004, TestSize.Level0)
{
    auto tokenKit = Security::AccessToken::AccessTokenKit::GetInterface();
    auto tokenIdKit = Security::AccessToken::TokenIdKit::GetInterface();
    ASSERT_NE(tokenKit, nullptr);
    ASSERT_NE(tokenIdKit, nullptr);
    EXPECT_CALL(*tokenKit, GetTokenTypeFlag(_))
        .WillOnce(Return(Security::AccessToken::TOKEN_HAP));
    EXPECT_CALL(*tokenKit, VerifyAccessToken(_, _))
        .WillOnce(Return(Security::AccessToken::PERMISSION_GRANTED));
    EXPECT_CALL(*tokenIdKit, IsSystemAppByFullTokenID(_))
        .WillOnce(Return(false));
    int32_t ret = AuthCoordinator::IsProviderAllowed();
    EXPECT_EQ(ret, NO_SYSTEMCALL);
    testing::Mock::VerifyAndClearExpectations(tokenKit.get());
    testing::Mock::VerifyAndClearExpectations(tokenIdKit.get());
}

HWTEST_F(AuthCoordinatorTest, IsProviderAllowedInvalidToken005, TestSize.Level0)
{
    auto tokenKit = Security::AccessToken::AccessTokenKit::GetInterface();
    ASSERT_NE(tokenKit, nullptr);
    EXPECT_CALL(*tokenKit, GetTokenTypeFlag(_))
        .WillOnce(Return(Security::AccessToken::TOKEN_INVALID));
    int32_t ret = AuthCoordinator::IsProviderAllowed();
    EXPECT_EQ(ret, NO_PERMISSION);
    testing::Mock::VerifyAndClearExpectations(tokenKit.get());
}

// ============== CreateAuthProvider 补充分支 ==============

HWTEST_F(AuthCoordinatorTest, CreateProviderNullCallback001, TestSize.Level0)
{
    sptr<IRemoteObject> providerRemote = nullptr;
    auto &coordinator = AuthCoordinator::GetInstance();
    int32_t ret = coordinator.CreateAuthProvider(7000, 7000, nullptr, "svc", providerRemote);
    EXPECT_EQ(ret, BAD_PARAM);
}

HWTEST_F(AuthCoordinatorTest, CreateProviderAddDeathRecipientFail001, TestSize.Level0)
{
    auto cb = sptr<MockRemoteObject>(new (std::nothrow) MockRemoteObject());
    ASSERT_NE(cb, nullptr);
    ON_CALL(*cb, AddDeathRecipient(_)).WillByDefault(Return(false));
    sptr<IRemoteObject> providerRemote = nullptr;
    auto &coordinator = AuthCoordinator::GetInstance();
    int32_t ret = coordinator.CreateAuthProvider(7100, 7100, cb, "svc", providerRemote);
    EXPECT_EQ(ret, AUTH_PROVIDER_INTERNAL_ERROR);
}

// ============== DestroyAuthProvider 补充分支 ==============

HWTEST_F(AuthCoordinatorTest, DestroyProviderNotFound001, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    sptr<IRemoteObject> providerRemote = nullptr;
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.CreateAuthProvider(7200, 7200, cb, "svc", providerRemote);
    // 构造一个不在集合中的 provider
    auto orphan = new AuthProviderSessionService(9999, 9999, "orphan", CreateRemoteObject());
    coordinator.DestroyAuthProvider(orphan);
    EXPECT_TRUE(orphan->IsValid());
    delete orphan;
}

// ============== RemoveProvider ==============

HWTEST_F(AuthCoordinatorTest, RemoveProviderNull001, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    sptr<IRemoteObject> providerRemote = nullptr;
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.CreateAuthProvider(3040, 3040, cb, "svc", providerRemote);
    auto *provider = static_cast<AuthProviderSessionService *>(providerRemote.GetRefPtr());
    coordinator.RemoveProvider(nullptr);  // null 入参应是无害早退
    EXPECT_TRUE(provider->IsValid());
    {
        std::lock_guard<ffrt::mutex> lock(coordinator.mutex_);
        EXPECT_EQ(1u, coordinator.providerSessions_.size());
    }
}

HWTEST_F(AuthCoordinatorTest, RemoveProviderValid001, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    sptr<IRemoteObject> providerRemote = nullptr;
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.CreateAuthProvider(7300, 7300, cb, "svc", providerRemote);
    auto *provider = static_cast<AuthProviderSessionService *>(providerRemote.GetRefPtr());
    sptr<AuthProviderSessionService> providerSptr = provider;
    coordinator.RemoveProvider(providerSptr);
    EXPECT_FALSE(provider->IsValid());
}

// ============== Destroy 与死亡回调双路径回归（take-once 幂等） ==============
// 回归场景: Destroy IPC 线程与 binder 死亡通知线程并发清理同一 provider 的 deathRecipient_。
// 修复前两条路径各自无锁置空（double-DecRef）可致 recipient 提前析构（UAF/SA 崩溃）；
// 修复后置空为取走（TakeDeathRecipient），任一顺序下成员槽位的强引用只递减一次。
// 单测以两路径交替到达模拟并发时序，校验第二次清理拿到空、重复清理无害。
HWTEST_F(AuthCoordinatorTest, DestroyThenRemoveProviderIdempotent001, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    sptr<IRemoteObject> providerRemote = nullptr;
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.CreateAuthProvider(7500, 7500, cb, "svc", providerRemote);
    auto *provider = static_cast<AuthProviderSessionService *>(providerRemote.GetRefPtr());
    sptr<AuthProviderSessionService> providerSptr = provider;
    coordinator.DestroyAuthProvider(provider);  // Destroy 先取走 recipient 并摘除注册
    EXPECT_EQ(nullptr, provider->GetDeathRecipient());
    coordinator.RemoveProvider(providerSptr);  // 死亡回调随后到达：Take 只会得到空
    EXPECT_EQ(nullptr, provider->GetDeathRecipient());
    EXPECT_FALSE(provider->IsValid());
    coordinator.DestroyAuthProvider(provider);  // 再来一次 Destroy：集合中已无，无害早退
    EXPECT_EQ(nullptr, provider->GetDeathRecipient());
}

HWTEST_F(AuthCoordinatorTest, RemoveProviderThenDestroyIdempotent001, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    sptr<IRemoteObject> providerRemote = nullptr;
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.CreateAuthProvider(7510, 7510, cb, "svc", providerRemote);
    auto *provider = static_cast<AuthProviderSessionService *>(providerRemote.GetRefPtr());
    sptr<AuthProviderSessionService> providerSptr = provider;
    coordinator.RemoveProvider(providerSptr);  // 死亡回调先清理：取走 recipient
    EXPECT_EQ(nullptr, provider->GetDeathRecipient());
    coordinator.DestroyAuthProvider(provider);  // Destroy 随后到达：集合已无此 provider，早退
    EXPECT_EQ(nullptr, provider->GetDeathRecipient());
    EXPECT_FALSE(provider->IsValid());
}

// ============== NotifyDegradedClient ==============

HWTEST_F(AuthCoordinatorTest, NotifyDegradedClientProxyNull001, TestSize.Level0)
{
    // callback 为 null → proxy 为 null → 提前返回
    sptr<AuthEventSessionService> session(
        new AuthEventSessionService(7400, 7400, AuthStrategy::ALLOW, TEST_DEFAULT_TIMEOUT_MS, nullptr));
    AuthEventInfo eventInfo(1001, "v1", "content");
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.NotifyDegradedClient(eventInfo, session.GetRefPtr());
    // seqnum 在投递前生成：投递失败也会消耗一个（pins 现实现顺序），下一个应为 2
    EXPECT_EQ(2, session->GenerateSeqnum());
}

HWTEST_F(AuthCoordinatorTest, NotifyDegradedClientValid001, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    EXPECT_CALL(*cb, SendRequest(_, _, _, _)).WillOnce(Return(SUCCESS));
    auto &manager = AuthEventSubscribeManager::GetInstance();
    sptr<IRemoteObject> sessionRemote = nullptr;
    CreateClientParams params;
    params.callerPid = 7401;
    params.callerUid = 7401;
    params.timeoutAllowFlag = 1;
    params.defaultTimeoutMs = TEST_DEFAULT_TIMEOUT_MS;
    params.callback = cb;
    manager.CreateAuthEventClient(params, sessionRemote);
    auto *session = static_cast<AuthEventSessionService *>(sessionRemote.GetRefPtr());
    ASSERT_NE(session, nullptr);
    AuthEventInfo eventInfo(1002, "v1", "content");
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.NotifyDegradedClient(eventInfo, session);
    testing::Mock::VerifyAndClearExpectations(cb.GetRefPtr());  // 本用例内同步校验:投递确实发生
    EXPECT_EQ(2, session->GenerateSeqnum());  // seqnum 在投递前生成，下一个应为 2
}

// ============== DispatchEventToClients ==============

// 辅助: 创建 RoutingContext 和 DispatchParams
static std::shared_ptr<AuthCoordinator::RoutingContext> MakeRoutingContext(int64_t eventId)
{
    auto ctx = std::make_shared<AuthCoordinator::RoutingContext>();
    ctx->eventId = eventId;
    return ctx;
}

// 辅助: 把 ctx 以 (clientId, seqnum) 写入分片路由表（等价分发侧注册循环的键发布）
static void RegisterSeqnumKey(const std::shared_ptr<AuthCoordinator::RoutingContext> &ctx,
    const std::string &clientId, int64_t seqnum)
{
    std::string key = AuthCoordinator::MakeSeqnumKey(clientId, seqnum);
    size_t idx = AuthCoordinator::GetSeqnumShardIndex(key);
    auto &coordinator = AuthCoordinator::GetInstance();
    std::lock_guard<ffrt::mutex> lk(coordinator.seqnumShards_[idx].mutex);
    coordinator.seqnumShards_[idx].seqnumToCtx[key] = ctx;
}

// 辅助: 从分片路由表移除 (clientId, seqnum) 键（用例收尾清理）
static void UnregisterSeqnumKey(const std::string &clientId, int64_t seqnum)
{
    std::string key = AuthCoordinator::MakeSeqnumKey(clientId, seqnum);
    size_t idx = AuthCoordinator::GetSeqnumShardIndex(key);
    auto &coordinator = AuthCoordinator::GetInstance();
    std::lock_guard<ffrt::mutex> lk(coordinator.seqnumShards_[idx].mutex);
    coordinator.seqnumShards_[idx].seqnumToCtx.erase(key);
}

// 辅助: 创建真实 client session 并把 clientId_ 覆盖为指定值（对齐手工注册的路由 key）
static AuthEventSessionService *MakeSessionWithClientId(const std::string &clientId, pid_t callerPid)
{
    CreateClientParams params;
    params.callerPid = callerPid;
    params.callerUid = static_cast<int32_t>(callerPid);
    params.timeoutAllowFlag = 1;
    params.defaultTimeoutMs = TEST_DEFAULT_TIMEOUT_MS;
    params.callback = CreateRemoteObject();
    sptr<IRemoteObject> sessionRemote = nullptr;
    auto &manager = AuthEventSubscribeManager::GetInstance();
    if (manager.CreateAuthEventClient(params, sessionRemote) != SUCCESS) {
        return nullptr;
    }
    auto *session = static_cast<AuthEventSessionService *>(sessionRemote.GetRefPtr());
    if (session != nullptr) {
        session->clientId_ = clientId;
    }
    return session;
}

HWTEST_F(AuthCoordinatorTest, DispatchEventNoSession001, TestSize.Level0)
{
    auto ctx = MakeRoutingContext(2001);
    AuthCoordinator::DispatchResult result;
    AuthEventInfo eventInfo(2001, "v1", "content");
    AuthCoordinator::DispatchParams params{eventInfo, *ctx, result, ctx};
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.DispatchEventToClients(params);
    EXPECT_EQ(ctx->sentClientCount, 0u);
}

HWTEST_F(AuthCoordinatorTest, DispatchEventDegrader001, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    EXPECT_CALL(*cb, SendRequest(_, _, _, _)).WillOnce(Return(SUCCESS));
    auto &manager = AuthEventSubscribeManager::GetInstance();
    sptr<IRemoteObject> sessionRemote = nullptr;
    CreateClientParams params;
    params.callerPid = 7501;
    params.callerUid = 7501;
    params.timeoutAllowFlag = 1;
    params.defaultTimeoutMs = TEST_DEFAULT_TIMEOUT_MS;
    params.callback = cb;
    manager.CreateAuthEventClient(params, sessionRemote);
    auto *session = static_cast<AuthEventSessionService *>(sessionRemote.GetRefPtr());
    ASSERT_NE(session, nullptr);

    {
        std::lock_guard<ffrt::mutex>(manager.mutex_);
        session->GetEventIds().insert(2002);
        session->RegisterEventService(2002, "svc-dispatch-degrader");
    }

    auto ctx = MakeRoutingContext(2002);
    AuthCoordinator::DispatchResult result;
    AuthClientStatus status(session->GetClientId(), true);  // isDegraded=true
    AuthEventInfo eventInfo(2002, "v1", "content");
    eventInfo.SetClientStatus({status});
    AuthCoordinator::DispatchParams dp{eventInfo, *ctx, result, ctx};
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.DispatchEventToClients(dp);
    EXPECT_EQ(ctx->sentClientCount, 0u);  // degrader 不计入 sentClientCount
}

HWTEST_F(AuthCoordinatorTest, DispatchEventNormal001, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    EXPECT_CALL(*cb, SendRequest(_, _, _, _)).WillOnce(Return(SUCCESS));
    auto &manager = AuthEventSubscribeManager::GetInstance();
    sptr<IRemoteObject> sessionRemote = nullptr;
    CreateClientParams params;
    params.callerPid = 7601;
    params.callerUid = 7601;
    params.timeoutAllowFlag = 1;
    params.defaultTimeoutMs = TEST_DEFAULT_TIMEOUT_MS;
    params.callback = cb;
    manager.CreateAuthEventClient(params, sessionRemote);
    auto *session = static_cast<AuthEventSessionService *>(sessionRemote.GetRefPtr());
    ASSERT_NE(session, nullptr);

    {
        std::lock_guard<ffrt::mutex>(manager.mutex_);
        session->GetEventIds().insert(2003);
        session->RegisterEventService(2003, "svc-dispatch-normal");
    }

    auto ctx = MakeRoutingContext(2003);
    AuthCoordinator::DispatchResult result;
    AuthEventInfo eventInfo(2003, "v1", "content");
    AuthCoordinator::DispatchParams dp{eventInfo, *ctx, result, ctx};
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.DispatchEventToClients(dp);
    EXPECT_EQ(ctx->sentClientCount, 1u);
    EXPECT_EQ(result.seqnums.size(), 1u);
    EXPECT_EQ(result.clientIds.size(), 1u);
}

// 告警2回归: 分片路由键必须在注册循环完成后统一发布（而非 RegisterNormalClient 逐 client
// 发布），注册期间 ctx（计数递增/clientAppInfos 写入）对外不可见。断言 API 边界不变量：
// dispatch 返回后（首个 OnAuthEvent 推送完成前），该 client 的分片键已发布且注册数据完整
HWTEST_F(AuthCoordinatorTest, DispatchEventPublishesShardKeys001, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    EXPECT_CALL(*cb, SendRequest(_, _, _, _)).WillOnce(Return(SUCCESS));
    auto &manager = AuthEventSubscribeManager::GetInstance();
    sptr<IRemoteObject> sessionRemote = nullptr;
    CreateClientParams params;
    params.callerPid = 7602;
    params.callerUid = 7602;
    params.timeoutAllowFlag = 1;
    params.defaultTimeoutMs = TEST_DEFAULT_TIMEOUT_MS;
    params.callback = cb;
    manager.CreateAuthEventClient(params, sessionRemote);
    auto *session = static_cast<AuthEventSessionService *>(sessionRemote.GetRefPtr());
    ASSERT_NE(session, nullptr);

    {
        std::lock_guard<ffrt::mutex> lk(manager.mutex_);
        session->GetEventIds().insert(2004);
        session->RegisterEventService(2004, "svc-dispatch-publish");
    }

    auto ctx = MakeRoutingContext(2004);
    AuthCoordinator::DispatchResult result;
    AuthEventInfo eventInfo(2004, "v1", "content");
    AuthCoordinator::DispatchParams dp{eventInfo, *ctx, result, ctx};
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.DispatchEventToClients(dp);
    EXPECT_EQ(ctx->sentClientCount, 1u);
    ASSERT_EQ(result.seqnums.size(), 1u);
    EXPECT_EQ(result.clientIds.size(), 1u);
    // 注册数据完整：计数/appInfo 在键发布前已写入锁内
    EXPECT_EQ(ctx->clientAppInfos.count(result.clientIds[0]), 1u);
    EXPECT_EQ(ctx->clientAppInfos[result.clientIds[0]].seqnum, result.seqnums[0]);
    // 分片键已发布：FindRoutingContext 可命中同一 ctx
    auto ctxPtr = coordinator.FindRoutingContext(result.clientIds[0], result.seqnums[0]);
    EXPECT_NE(ctxPtr, nullptr);
    EXPECT_EQ(ctxPtr->eventId, 2004);
    // 清理分片键（对应 WaitForCompletion 的清理路径）
    std::string key = AuthCoordinator::MakeSeqnumKey(result.clientIds[0], result.seqnums[0]);
    size_t idx = AuthCoordinator::GetSeqnumShardIndex(key);
    std::lock_guard<ffrt::mutex> lk(coordinator.seqnumShards_[idx].mutex);
    coordinator.seqnumShards_[idx].seqnumToCtx.erase(key);
}

// ============== EvaluateStrictPolicy ==============

HWTEST_F(AuthCoordinatorTest, EvaluateStrictPolicyDeny001, TestSize.Level0)
{
    auto ctx = MakeRoutingContext(3001);
    ctx->resultPromise = std::make_shared<ffrt::promise<AuthResult>>();
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.EvaluateStrictPolicy(*ctx, AuthStrategy::DENY, 3001, "client_deny_3001");
    EXPECT_EQ(ctx->mergedAuthStrategy, AuthStrategy::DENY);
    EXPECT_TRUE(ctx->completed);
    EXPECT_TRUE(ctx->resultPromiseSatisfied);
}

HWTEST_F(AuthCoordinatorTest, EvaluateStrictPolicyAllAllow001, TestSize.Level0)
{
    auto ctx = MakeRoutingContext(3002);
    ctx->resultPromise = std::make_shared<ffrt::promise<AuthResult>>();
    ctx->sentClientCount = 0;
    ctx->defaultDenyCount = 0;
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.EvaluateStrictPolicy(*ctx, AuthStrategy::ALLOW, 3002, "client_allow_3002");
    EXPECT_EQ(ctx->mergedAuthStrategy, AuthStrategy::ALLOW);
    EXPECT_TRUE(ctx->completed);
    EXPECT_TRUE(ctx->resultPromiseSatisfied);
}

HWTEST_F(AuthCoordinatorTest, EvaluateStrictPolicyPartial001, TestSize.Level0)
{
    auto ctx = MakeRoutingContext(3003);
    ctx->sentClientCount = 2;  // 还有未回填的 client → 不完成
    ctx->defaultDenyCount = 0;
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.EvaluateStrictPolicy(*ctx, AuthStrategy::ALLOW, 3003, "client_partial_3003");
    EXPECT_FALSE(ctx->completed);
}

HWTEST_F(AuthCoordinatorTest, EvaluateStrictPolicyNullPromise001, TestSize.Level0)
{
    auto ctx = MakeRoutingContext(3004);
    ctx->resultPromise = nullptr;  // null promise → 不 set_value
    ctx->sentClientCount = 0;
    ctx->defaultDenyCount = 0;
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.EvaluateStrictPolicy(*ctx, AuthStrategy::ALLOW, 3004, "client_null_3004");
    EXPECT_EQ(ctx->mergedAuthStrategy, AuthStrategy::ALLOW);
    EXPECT_TRUE(ctx->completed);
    EXPECT_FALSE(ctx->resultPromiseSatisfied);  // promise null 不置 true
}

// ============== HandleTimeoutClient ==============

HWTEST_F(AuthCoordinatorTest, HandleTimeoutClientDeny001, TestSize.Level0)
{
    auto ctx = MakeRoutingContext(3501);
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.HandleTimeoutClient(*ctx, "c1", AuthStrategy::DENY);
    // PR #544: 超时场景 clientResults 统一记 TIMEOUT（表示超时未回填），mergedAuthStrategy 才记 DENY
    EXPECT_EQ(ctx->clientResults["c1"], AuthStrategy::TIMEOUT);
    EXPECT_EQ(ctx->mergedAuthStrategy, AuthStrategy::DENY);
    EXPECT_TRUE(ctx->completed);
}

HWTEST_F(AuthCoordinatorTest, HandleTimeoutClientAllow001, TestSize.Level0)
{
    auto ctx = MakeRoutingContext(3502);
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.HandleTimeoutClient(*ctx, "c2", AuthStrategy::ALLOW);
    // ALLOW 超时：clientResults 记 TIMEOUT，不触发阻断
    EXPECT_EQ(ctx->clientResults["c2"], AuthStrategy::TIMEOUT);
    EXPECT_EQ(ctx->mergedAuthStrategy, AuthStrategy::ALLOW);
    EXPECT_FALSE(ctx->completed);
}

// ============== DecrementCounters ==============

HWTEST_F(AuthCoordinatorTest, DecrementCountersAllow001, TestSize.Level0)
{
    auto ctx = MakeRoutingContext(4001);
    ctx->sentClientCount = 3;
    ctx->defaultDenyCount = 1;
    ctx->clientTimeoutStrategies["c1"] = AuthStrategy::ALLOW;
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.DecrementCounters(*ctx, "c1");
    EXPECT_EQ(ctx->sentClientCount, 2u);
    EXPECT_EQ(ctx->defaultDenyCount, 1u);  // ALLOW 不减 defaultDenyCount
}

HWTEST_F(AuthCoordinatorTest, DecrementCountersDeny001, TestSize.Level0)
{
    auto ctx = MakeRoutingContext(4002);
    ctx->sentClientCount = 3;
    ctx->defaultDenyCount = 2;
    ctx->clientTimeoutStrategies["c1"] = AuthStrategy::DENY;
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.DecrementCounters(*ctx, "c1");
    EXPECT_EQ(ctx->sentClientCount, 2u);
    EXPECT_EQ(ctx->defaultDenyCount, 1u);  // DENY 减 defaultDenyCount
}

HWTEST_F(AuthCoordinatorTest, DecrementCountersZero001, TestSize.Level0)
{
    auto ctx = MakeRoutingContext(4003);
    ctx->sentClientCount = 0;  // 已为 0 → 不减
    ctx->defaultDenyCount = 0;
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.DecrementCounters(*ctx, "c1");
    EXPECT_EQ(ctx->sentClientCount, 0u);
}

// ============== RecordClientResult ==============

HWTEST_F(AuthCoordinatorTest, RecordClientResultCompleted001, TestSize.Level0)
{
    auto ctx = MakeRoutingContext(5001);
    ctx->completed = true;  // 已完成 → 跳过
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.RecordClientResult(*ctx, "c1", AuthStrategy::ALLOW);
    EXPECT_TRUE(ctx->clientResults.empty());  // completed 时不记录
}

HWTEST_F(AuthCoordinatorTest, RecordClientResultNormal001, TestSize.Level0)
{
    auto ctx = MakeRoutingContext(5002);
    ctx->sentClientCount = 1;
    ctx->clientTimeoutStrategies["c1"] = AuthStrategy::ALLOW;
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.RecordClientResult(*ctx, "c1", AuthStrategy::ALLOW);
    EXPECT_EQ(ctx->clientResults["c1"], AuthStrategy::ALLOW);
    EXPECT_EQ(ctx->sentClientCount, 0u);
    EXPECT_TRUE(ctx->completed);  // 全部回填 → ALLOW 完成
}

// 告警2回归: 同一 client 重复回填（恶意 client 在 400ms 窗口内重放同一 seqnum）必须幂等，
// 否则 DecrementCounters 双减导致"全部完成"误判提前、漏掉其他 client 的意见
HWTEST_F(AuthCoordinatorTest, RecordClientResultDuplicate001, TestSize.Level0)
{
    auto ctx = MakeRoutingContext(5004);
    ctx->sentClientCount = 2;  // c1 + c2，c2 未回填
    ctx->clientTimeoutStrategies["c1"] = AuthStrategy::ALLOW;
    ctx->clientTimeoutStrategies["c2"] = AuthStrategy::ALLOW;
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.RecordClientResult(*ctx, "c1", AuthStrategy::ALLOW);
    EXPECT_EQ(ctx->clientResults["c1"], AuthStrategy::ALLOW);
    EXPECT_EQ(ctx->sentClientCount, 1u);  // 2-1
    EXPECT_FALSE(ctx->completed);        // c2 未回填，不能提前完成
    // 重放同一 client：跳过，计数不双减
    coordinator.RecordClientResult(*ctx, "c1", AuthStrategy::DENY);
    EXPECT_EQ(ctx->clientResults.size(), 1u);
    EXPECT_EQ(ctx->clientResults["c1"], AuthStrategy::ALLOW);  // 首次结果不被覆盖
    EXPECT_EQ(ctx->sentClientCount, 1u);
    EXPECT_FALSE(ctx->completed);
}

// ============== FindRoutingContext ==============

HWTEST_F(AuthCoordinatorTest, FindRoutingContextNotFound001, TestSize.Level0)
{
    auto &coordinator = AuthCoordinator::GetInstance();
    auto ctxPtr = coordinator.FindRoutingContext("no_such_client", 99999);
    EXPECT_EQ(ctxPtr, nullptr);
}

HWTEST_F(AuthCoordinatorTest, FindRoutingContextFound001, TestSize.Level0)
{
    auto &coordinator = AuthCoordinator::GetInstance();
    std::string clientId = "test_client_5101";
    int64_t seqnum = 5101;
    auto ctx = MakeRoutingContext(5101);
    std::string key = AuthCoordinator::MakeSeqnumKey(clientId, seqnum);
    size_t idx = AuthCoordinator::GetSeqnumShardIndex(key);
    {
        std::lock_guard<ffrt::mutex> lk(coordinator.seqnumShards_[idx].mutex);
        coordinator.seqnumShards_[idx].seqnumToCtx[key] = ctx;
    }
    auto ctxPtr = coordinator.FindRoutingContext(clientId, seqnum);
    EXPECT_NE(ctxPtr, nullptr);
    EXPECT_EQ(ctxPtr->eventId, 5101);
    // 清理
    {
        std::lock_guard<ffrt::mutex> lk(coordinator.seqnumShards_[idx].mutex);
        coordinator.seqnumShards_[idx].seqnumToCtx.erase(key);
    }
}

// ============== SetAuthResult 补充分支 ==============

HWTEST_F(AuthCoordinatorTest, SetAuthResultNullSession001, TestSize.Level0)
{
    AuthEvent event(6001);
    auto &coordinator = AuthCoordinator::GetInstance();
    int32_t ret = coordinator.SetAuthResult(nullptr, event, AuthStrategy::ALLOW);
    EXPECT_EQ(ret, BAD_PARAM);
}

HWTEST_F(AuthCoordinatorTest, SetAuthResultDeny001, TestSize.Level0)
{
    auto &coordinator = AuthCoordinator::GetInstance();
    // 构造 ctx 并注册到分片
    std::string clientId = "deny_client_6101";
    int64_t seqnum = 6101;
    auto ctx = MakeRoutingContext(6101);
    ctx->sentClientCount = 1;
    ctx->clientTimeoutStrategies[clientId] = AuthStrategy::DENY;
    ctx->clientAppInfos[clientId] = {7000, 7000, seqnum};
    ctx->eventContent = "content";
    ctx->beginTime = 1234567890;
    std::string key = AuthCoordinator::MakeSeqnumKey(clientId, seqnum);
    size_t idx = AuthCoordinator::GetSeqnumShardIndex(key);
    {
        std::lock_guard<ffrt::mutex> lk(coordinator.seqnumShards_[idx].mutex);
        coordinator.seqnumShards_[idx].seqnumToCtx[key] = ctx;
    }

    // 构造一个 session（clientId 需匹配）
    auto cb = CreateRemoteObject();
    auto &manager = AuthEventSubscribeManager::GetInstance();
    sptr<IRemoteObject> sessionRemote = nullptr;
    CreateClientParams params;
    params.callerPid = 7000;
    params.callerUid = 7000;
    params.timeoutAllowFlag = 0;
    params.defaultTimeoutMs = TEST_DEFAULT_TIMEOUT_MS;
    params.callback = cb;
    manager.CreateAuthEventClient(params, sessionRemote);
    auto *session = static_cast<AuthEventSessionService *>(sessionRemote.GetRefPtr());
    ASSERT_NE(session, nullptr);
    // 覆盖 clientId 为我们注册的 key
    session->clientId_ = clientId;

    AuthEvent event(6101);
    event.SetSeqnum(seqnum);
    int32_t ret = coordinator.SetAuthResult(session, event, AuthStrategy::DENY);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_EQ(ctx->clientResults[clientId], AuthStrategy::DENY);
    EXPECT_EQ(ctx->mergedAuthStrategy, AuthStrategy::DENY);

    // 清理
    {
        std::lock_guard<ffrt::mutex> lk(coordinator.seqnumShards_[idx].mutex);
        coordinator.seqnumShards_[idx].seqnumToCtx.erase(key);
    }
}

// 告警2回归: 同一 seqnum 重复回填（集成级）——SetAuthResult 重放受理但幂等，
// 只记一次结果、计数只减一次，不因双减导致聚合误判提前
HWTEST_F(AuthCoordinatorTest, SetAuthResultDuplicateReply001, TestSize.Level0)
{
    auto &coordinator = AuthCoordinator::GetInstance();
    std::string clientId = "dup_client_6102";
    int64_t seqnum = 6102;
    auto ctx = MakeRoutingContext(6102);
    ctx->sentClientCount = 2;  // 两 client，另一个尚未回填
    ctx->clientTimeoutStrategies[clientId] = AuthStrategy::ALLOW;
    ctx->clientAppInfos[clientId] = {7100, 7100, seqnum};
    ctx->eventContent = "content";
    ctx->beginTime = 1234567890;
    std::string key = AuthCoordinator::MakeSeqnumKey(clientId, seqnum);
    size_t idx = AuthCoordinator::GetSeqnumShardIndex(key);
    {
        std::lock_guard<ffrt::mutex> lk(coordinator.seqnumShards_[idx].mutex);
        coordinator.seqnumShards_[idx].seqnumToCtx[key] = ctx;
    }

    auto cb = CreateRemoteObject();
    auto &manager = AuthEventSubscribeManager::GetInstance();
    sptr<IRemoteObject> sessionRemote = nullptr;
    CreateClientParams params;
    params.callerPid = 7100;
    params.callerUid = 7100;
    params.timeoutAllowFlag = 1;
    params.defaultTimeoutMs = TEST_DEFAULT_TIMEOUT_MS;
    params.callback = cb;
    manager.CreateAuthEventClient(params, sessionRemote);
    auto *session = static_cast<AuthEventSessionService *>(sessionRemote.GetRefPtr());
    ASSERT_NE(session, nullptr);
    session->clientId_ = clientId;

    AuthEvent event(6102);
    event.SetSeqnum(seqnum);
    EXPECT_EQ(coordinator.SetAuthResult(session, event, AuthStrategy::ALLOW), SUCCESS);
    EXPECT_EQ(ctx->sentClientCount, 1u);  // 2-1
    EXPECT_FALSE(ctx->completed);        // 另一 client 未回填，不能提前完成
    // 重放同一 seqnum（改报 DENY 试图误阻断）：受理但幂等，计数不双减、结果不覆盖
    EXPECT_EQ(coordinator.SetAuthResult(session, event, AuthStrategy::DENY), SUCCESS);
    EXPECT_EQ(ctx->sentClientCount, 1u);
    EXPECT_EQ(ctx->clientResults.size(), 1u);
    EXPECT_EQ(ctx->clientResults[clientId], AuthStrategy::ALLOW);
    EXPECT_FALSE(ctx->completed);  // 重放的 DENY 不触发误阻断
    EXPECT_EQ(ctx->mergedAuthStrategy, AuthStrategy::ALLOW);

    // 清理
    {
        std::lock_guard<ffrt::mutex> lk(coordinator.seqnumShards_[idx].mutex);
        coordinator.seqnumShards_[idx].seqnumToCtx.erase(key);
    }
}

// 两 client 场景的重复回填安全回归（认证绕过防护，与上方单 client 幂等用例互补）：
// c1 重放受理但幂等——计数不双减、聚合不提前完成、结果不被改写；c2 的真实 DENY 照常生效
HWTEST_F(AuthCoordinatorTest, SetAuthResultDuplicateReplyIdempotent001, TestSize.Level0)
{
    auto &coordinator = AuthCoordinator::GetInstance();
    std::string c1 = "dup_idem_c1";
    std::string c2 = "dup_idem_c2";
    int64_t seq1 = 6151;
    int64_t seq2 = 6152;
    auto ctx = MakeRoutingContext(6150);
    ctx->sentClientCount = 2;
    ctx->eventContent = "dup_idem";
    ctx->beginTime = 1234567890;
    ctx->resultPromise = std::make_shared<ffrt::promise<AuthResult>>();
    ctx->clientTimeoutStrategies[c1] = AuthStrategy::ALLOW;
    ctx->clientTimeoutStrategies[c2] = AuthStrategy::ALLOW;
    ctx->clientAppInfos[c1] = {7400, 7400, seq1};
    ctx->clientAppInfos[c2] = {7401, 7401, seq2};
    RegisterSeqnumKey(ctx, c1, seq1);
    RegisterSeqnumKey(ctx, c2, seq2);
    auto *session1 = MakeSessionWithClientId(c1, 7400);
    ASSERT_NE(session1, nullptr);
    auto *session2 = MakeSessionWithClientId(c2, 7401);
    ASSERT_NE(session2, nullptr);

    // 1. c1 首次回填 ALLOW：受理，聚合未完成（c2 仍未回填）
    AuthEvent event1(6150);
    event1.SetSeqnum(seq1);
    EXPECT_EQ(SUCCESS, coordinator.SetAuthResult(session1, event1, AuthStrategy::ALLOW));
    EXPECT_EQ(ctx->sentClientCount, 1u);
    EXPECT_FALSE(ctx->completed);
    // 2. c1 重放（改报 DENY）：受理但幂等——计数不双减、结果不覆盖、聚合承诺不提前满足
    EXPECT_EQ(SUCCESS, coordinator.SetAuthResult(session1, event1, AuthStrategy::DENY));
    EXPECT_EQ(ctx->sentClientCount, 1u);                     // 未被二次递减
    EXPECT_EQ(ctx->clientResults.size(), 1u);               // 幂等不新增记录
    EXPECT_EQ(ctx->clientResults[c1], AuthStrategy::ALLOW);  // 原结果不被重放覆盖
    EXPECT_FALSE(ctx->completed);                            // 未被提前完成
    EXPECT_FALSE(ctx->resultPromiseSatisfied);              // 提前 ALLOW 被阻断
    // 3. c2 真实回填 DENY：从严策略照常生效
    AuthEvent event2(6150);
    event2.SetSeqnum(seq2);
    EXPECT_EQ(SUCCESS, coordinator.SetAuthResult(session2, event2, AuthStrategy::DENY));
    EXPECT_EQ(ctx->mergedAuthStrategy, AuthStrategy::DENY);
    EXPECT_TRUE(ctx->completed);
    EXPECT_TRUE(ctx->resultPromiseSatisfied);
    UnregisterSeqnumKey(c1, seq1);
    UnregisterSeqnumKey(c2, seq2);
}

// 回填绑定校验：seqnum 命中但 eventId 与分发实例不一致 → fail-closed 拒绝，不记录不计数
HWTEST_F(AuthCoordinatorTest, SetAuthResultEventIdMismatch001, TestSize.Level0)
{
    auto &coordinator = AuthCoordinator::GetInstance();
    std::string c1 = "mismatch_c1";
    int64_t seq1 = 6161;
    auto ctx = MakeRoutingContext(6160);
    ctx->sentClientCount = 1;
    ctx->eventContent = "mismatch";
    ctx->beginTime = 1234567890;
    ctx->clientTimeoutStrategies[c1] = AuthStrategy::ALLOW;
    RegisterSeqnumKey(ctx, c1, seq1);
    auto *session = MakeSessionWithClientId(c1, 7450);
    ASSERT_NE(session, nullptr);

    AuthEvent event(6199);  // eventId 与 ctx(6160) 错配
    event.SetSeqnum(seq1);
    EXPECT_EQ(BAD_PARAM, coordinator.SetAuthResult(session, event, AuthStrategy::DENY));
    EXPECT_EQ(ctx->sentClientCount, 1u);       // 计数未动
    EXPECT_TRUE(ctx->clientResults.empty());   // 未记录
    EXPECT_FALSE(ctx->completed);              // 未完成
    UnregisterSeqnumKey(c1, seq1);  // 错配回填不消费键，需手动清理
}

// 告警2回归: seqnum 为 per-client 递增计数、可被已授权客户端预测。恶意客户端在收到
// OnAuthEvent 推送前用"预测的下一个 seqnum"提前回填——分片键仅在注册循环完成后统一
// 发布，此刻键不存在 → NOT_FOUND，ctx（计数/map）不可被并发触碰
HWTEST_F(AuthCoordinatorTest, SetAuthResultBeforePublish001, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    auto &manager = AuthEventSubscribeManager::GetInstance();
    sptr<IRemoteObject> sessionRemote = nullptr;
    CreateClientParams params;
    params.callerPid = 7200;
    params.callerUid = 7200;
    params.timeoutAllowFlag = 1;
    params.defaultTimeoutMs = TEST_DEFAULT_TIMEOUT_MS;
    params.callback = cb;
    manager.CreateAuthEventClient(params, sessionRemote);
    auto *session = static_cast<AuthEventSessionService *>(sessionRemote.GetRefPtr());
    ASSERT_NE(session, nullptr);
    int64_t predicted = session->GenerateSeqnum() + 1;  // 预测下一次分发将使用的 seqnum
    AuthEvent event(6103);
    event.SetSeqnum(predicted);
    auto &coordinator = AuthCoordinator::GetInstance();
    EXPECT_EQ(coordinator.SetAuthResult(session, event, AuthStrategy::DENY), NOT_FOUND);
}

// ============== BuildAuthResult ==============

HWTEST_F(AuthCoordinatorTest, BuildAuthResultEmpty001, TestSize.Level0)
{
    auto ctx = MakeRoutingContext(7001);
    AuthResult result;
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.BuildAuthResult(*ctx, result);
    EXPECT_EQ(result.GetMergedAuthStrategy(), AuthStrategy::ALLOW);
}

HWTEST_F(AuthCoordinatorTest, BuildAuthResultWithResults001, TestSize.Level0)
{
    auto ctx = MakeRoutingContext(7002);
    ctx->mergedAuthStrategy = AuthStrategy::DENY;
    ctx->clientResults["c1"] = AuthStrategy::DENY;
    ctx->clientResults["c2"] = AuthStrategy::ALLOW;
    AuthResult result;
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.BuildAuthResult(*ctx, result);
    EXPECT_EQ(result.GetMergedAuthStrategy(), AuthStrategy::DENY);
}

// ============== NotifyAuthResult ==============

HWTEST_F(AuthCoordinatorTest, NotifyAuthResultNullCallback001, TestSize.Level0)
{
    AuthResult result;
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.NotifyAuthResult(nullptr, result, 99001);  // null 早退，无 IPC
    // null 调用不破坏后续有效投递：同 mock 上恰一次 SendRequest（本用例内同步校验）
    auto cb = CreateRemoteObject();
    EXPECT_CALL(*cb, SendRequest(_, _, _, _)).Times(1).WillOnce(Return(SUCCESS));
    coordinator.NotifyAuthResult(cb, result, 99001);
    testing::Mock::VerifyAndClearExpectations(cb.GetRefPtr());
}

HWTEST_F(AuthCoordinatorTest, NotifyAuthResultValid001, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    EXPECT_CALL(*cb, SendRequest(_, _, _, _)).WillOnce(Return(SUCCESS));
    AuthResult result;
    result.SetMergedAuthStrategy(AuthStrategy::DENY);
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.NotifyAuthResult(cb, result, 99001);
    SUCCEED();
}

// ============== CollectClientInfos ==============

HWTEST_F(AuthCoordinatorTest, CollectClientInfosEmpty001, TestSize.Level0)
{
    auto &coordinator = AuthCoordinator::GetInstance();
    auto infos = coordinator.CollectClientInfos("svc_collect_empty_ut");
    EXPECT_TRUE(infos.empty());
}

HWTEST_F(AuthCoordinatorTest, CollectClientInfosWithSessions001, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    auto &manager = AuthEventSubscribeManager::GetInstance();
    sptr<IRemoteObject> sessionRemote = nullptr;
    CreateClientParams params;
    params.callerPid = 7100;
    params.callerUid = 7100;
    params.timeoutAllowFlag = 1;
    params.defaultTimeoutMs = TEST_DEFAULT_TIMEOUT_MS;
    params.callback = cb;
    ASSERT_EQ(manager.CreateAuthEventClient(params, sessionRemote), SUCCESS);
    auto *session = static_cast<AuthEventSessionService *>(sessionRemote.GetRefPtr());
    ASSERT_NE(session, nullptr);
    {
        // 事件注册的 serviceId 必须与 CollectClientInfos 查询一致，
        // 否则按 serviceId 过滤时匹配不到（此前注册"svc-svc_collect_ut"却查询"svc_collect_ut"导致恒为 0）
        std::lock_guard<ffrt::mutex> lock(manager.mutex_);
        session->GetEventIds().insert(2003);
        session->RegisterEventService(2003, "svc_collect_ut");
    }
    auto &coordinator = AuthCoordinator::GetInstance();
    auto infos = coordinator.CollectClientInfos("svc_collect_ut");
    EXPECT_EQ(infos.size(), 1u);
}

// 并发冒烟: 一线程循环收集、另一线程持管理器锁增删订阅（对应生产并发模型：
// 订阅变更与状态收集并发执行）。修复前收集方锁外遍历会话的 eventIds_/eventServiceMap_，
// 与持锁增删构成数据竞争；修复后收集整体在管理器锁内完成，并发下不崩且不变量稳定。
HWTEST_F(AuthCoordinatorTest, CollectClientInfosConcurrentWithSubscribe001, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    auto &manager = AuthEventSubscribeManager::GetInstance();
    CreateClientParams params;
    params.callerPid = 7150;
    params.callerUid = 7150;
    params.timeoutAllowFlag = 1;
    params.defaultTimeoutMs = TEST_DEFAULT_TIMEOUT_MS;
    params.callback = cb;
    sptr<IRemoteObject> sessionRemote = nullptr;
    ASSERT_EQ(manager.CreateAuthEventClient(params, sessionRemote), SUCCESS);
    auto *session = static_cast<AuthEventSessionService *>(sessionRemote.GetRefPtr());
    ASSERT_NE(session, nullptr);
    constexpr int64_t baseEventId = 7151;
    constexpr int64_t toggleEventId = 7152;
    {
        std::lock_guard<ffrt::mutex> lock(manager.mutex_);
        session->GetEventIds().insert(baseEventId);
        session->RegisterEventService(baseEventId, "svc_race_ut");
        session->RegisterEventService(toggleEventId, "svc_race_ut");
    }
    auto &coordinator = AuthCoordinator::GetInstance();
    // gtest 断言非线程安全：worker 内只记录不变量破坏计数，join 后统一断言
    std::atomic<bool> stop {false};
    std::atomic<int> invariantBroken {0};
    std::thread collector([&coordinator, &stop, &invariantBroken]() {
        while (!stop.load(std::memory_order_relaxed)) {
            auto infos = coordinator.CollectClientInfos("svc_race_ut");
            // 不变量：该 serviceId 至多一个 client、其至多订阅两个事件（base + toggle）
            if (infos.size() > 1 || (infos.size() == 1 && infos[0].GetSubscribedEvents().size() > 2)) {
                invariantBroken.fetch_add(1);
            }
        }
    });
    // 变更线程与生产同语义：对 eventIds_ 的增删均持管理器锁
    for (int i = 0; i < 2000; ++i) {
        std::lock_guard<ffrt::mutex> lock(manager.mutex_);
        if (i % 2 == 0) {
            session->GetEventIds().insert(toggleEventId);
        } else {
            session->GetEventIds().erase(toggleEventId);
        }
    }
    stop.store(true, std::memory_order_relaxed);
    collector.join();
    EXPECT_EQ(0, invariantBroken.load());
    // 静默期（无并发变更）后收集结果稳定：仅剩 base 事件
    auto infos = coordinator.CollectClientInfos("svc_race_ut");
    ASSERT_EQ(1U, infos.size());
    EXPECT_EQ(1U, infos[0].GetSubscribedEvents().size());
}

// 并发自增不重不漏: 多线程对同一会话 GenerateSeqnum，全量结果应恰为 1..N*M 无重复。
// 修复前非原子 ++ 在争用下丢增量 → seqnum 重复 → 分片路由键冲突 → 结果路由进错误请求；
// atomic 化后此断言确定性成立。
HWTEST_F(AuthCoordinatorTest, GenerateSeqnumConcurrent001, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    auto &manager = AuthEventSubscribeManager::GetInstance();
    CreateClientParams params;
    params.callerPid = 7160;
    params.callerUid = 7160;
    params.timeoutAllowFlag = 1;
    params.defaultTimeoutMs = TEST_DEFAULT_TIMEOUT_MS;
    params.callback = cb;
    sptr<IRemoteObject> sessionRemote = nullptr;
    ASSERT_EQ(manager.CreateAuthEventClient(params, sessionRemote), SUCCESS);
    auto *session = static_cast<AuthEventSessionService *>(sessionRemote.GetRefPtr());
    ASSERT_NE(session, nullptr);

    constexpr int threadCount = 4;
    constexpr int incrementsPerThread = 5000;
    std::vector<std::vector<int64_t>> results(threadCount);
    std::vector<std::thread> workers;
    for (int t = 0; t < threadCount; ++t) {
        // 每线程只写自己的 results[t]，无共享容器竞争
        workers.emplace_back([session, &results, t]() {
            for (int i = 0; i < incrementsPerThread; ++i) {
                results[t].push_back(session->GenerateSeqnum());
            }
        });
    }
    for (auto &worker : workers) {
        worker.join();
    }
    std::set<int64_t> unique;
    for (const auto &result : results) {
        unique.insert(result.begin(), result.end());
    }
    // 新会话计数器从 0 起：全量结果应为 1..threadCount*incrementsPerThread，不重不漏
    EXPECT_EQ(static_cast<size_t>(threadCount) * incrementsPerThread, unique.size());
    EXPECT_EQ(1, *unique.begin());
    EXPECT_EQ(static_cast<int64_t>(threadCount) * incrementsPerThread, *unique.rbegin());
}

// ============== NotifyClientStatusChanged ==============

HWTEST_F(AuthCoordinatorTest, NotifyClientStatusChangedNoProvider001, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    EXPECT_CALL(*cb, SendRequest(_, _, _, _)).Times(0);  // 无 provider 注册，全链路无 IPC
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.NotifyClientStatusChanged("svc_no_provider");
    testing::Mock::VerifyAndClearExpectations(cb.GetRefPtr());
}

HWTEST_F(AuthCoordinatorTest, NotifyClientStatusChangedNoMatch001, TestSize.Level0)
{
    // provider 存在但 serviceId 不匹配 → 不回调
    auto cb = CreateRemoteObject();
    sptr<IRemoteObject> providerRemote = nullptr;
    auto &coordinator = AuthCoordinator::GetInstance();
    // CreateAuthProvider 末尾会对匹配 provider 下发一次当前订阅列表，先单独消费掉该调用
    EXPECT_CALL(*cb, SendRequest(_, _, _, _)).WillOnce(Return(SUCCESS));
    coordinator.CreateAuthProvider(7300, 7300, cb, "svc_match", providerRemote);
    testing::Mock::VerifyAndClearExpectations(cb.GetRefPtr());
    EXPECT_CALL(*cb, SendRequest(_, _, _, _)).Times(0);  // 此后 serviceId 不匹配的通知不应有任何 IPC
    coordinator.NotifyClientStatusChanged("svc_no_match");
    testing::Mock::VerifyAndClearExpectations(cb.GetRefPtr());  // 本用例内同步校验
}

HWTEST_F(AuthCoordinatorTest, NotifyClientStatusChangedValid001, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    sptr<IRemoteObject> providerRemote = nullptr;
    auto &coordinator = AuthCoordinator::GetInstance();
    // 先单独消费 CreateAuthProvider 末尾的下发调用
    EXPECT_CALL(*cb, SendRequest(_, _, _, _)).WillOnce(Return(SUCCESS));
    coordinator.CreateAuthProvider(7301, 7301, cb, "svc_match", providerRemote);
    testing::Mock::VerifyAndClearExpectations(cb.GetRefPtr());
    // 每次状态变更对每个匹配 provider 恰好一次 IPC（精确计数，不含创建期调用）
    EXPECT_CALL(*cb, SendRequest(_, _, _, _)).Times(1).WillOnce(Return(SUCCESS));
    coordinator.NotifyClientStatusChanged("svc_match");
    testing::Mock::VerifyAndClearExpectations(cb.GetRefPtr());
}

// ============== MakeSeqnumKey + GetSeqnumShardIndex ==============

HWTEST_F(AuthCoordinatorTest, MakeSeqnumKey001, TestSize.Level0)
{
    std::string key = AuthCoordinator::MakeSeqnumKey("client_1", 12345);
    EXPECT_EQ(key, "client_1_12345");
}

HWTEST_F(AuthCoordinatorTest, GetSeqnumShardIndex001, TestSize.Level0)
{
    for (int i = 0; i < 100; ++i) {
        std::string key = "client_" + std::to_string(i);
        size_t idx = AuthCoordinator::GetSeqnumShardIndex(key);
        EXPECT_LT(idx, SEQNUM_SHARD_COUNT);
    }
}

// ============== AuthProviderSessionDeathRecipient ==============

HWTEST_F(AuthCoordinatorTest, DeathRecipientPromoteFail001, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    sptr<IRemoteObject> providerRemote = nullptr;
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.CreateAuthProvider(7410, 7410, cb, "svc", providerRemote);
    auto *provider = static_cast<AuthProviderSessionService *>(providerRemote.GetRefPtr());
    wptr<AuthProviderSessionService> wp = nullptr;
    auto recipient = new AuthProviderSessionDeathRecipient(wp);
    wptr<IRemoteObject> remote = nullptr;
    recipient->OnRemoteDied(remote);  // promote 失败 → 直接返回
    // 无法提升的弱引用不应误清任何会话
    EXPECT_TRUE(provider->IsValid());
    {
        std::lock_guard<ffrt::mutex> lock(coordinator.mutex_);
        EXPECT_EQ(1u, coordinator.providerSessions_.size());
    }
    delete recipient;
}

HWTEST_F(AuthCoordinatorTest, DeathRecipientValid001, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    sptr<IRemoteObject> providerRemote = nullptr;
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.CreateAuthProvider(7400, 7400, cb, "svc", providerRemote);
    auto *provider = static_cast<AuthProviderSessionService *>(providerRemote.GetRefPtr());
    wptr<AuthProviderSessionService> wp = provider;
    auto recipient = new AuthProviderSessionDeathRecipient(wp);
    wptr<IRemoteObject> remote = cb;
    recipient->OnRemoteDied(remote);
    EXPECT_FALSE(provider->IsValid());
    delete recipient;
}

// ============== SatisfyResultPromise ==============
// 覆盖 SatisfyResultPromise 三分支: null promise / already satisfied / 正常 set_value

HWTEST_F(AuthCoordinatorTest, SatisfyResultPromiseNull001, TestSize.Level0)
{
    auto ctx = MakeRoutingContext(8001);
    ctx->resultPromise = nullptr;  // null promise → 早返回打 E 级日志
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.SatisfyResultPromise(*ctx);
    EXPECT_FALSE(ctx->resultPromiseSatisfied);
}

HWTEST_F(AuthCoordinatorTest, SatisfyResultPromiseAlreadySatisfied001, TestSize.Level0)
{
    auto ctx = MakeRoutingContext(8002);
    ctx->resultPromise = std::make_shared<ffrt::promise<AuthResult>>();
    AuthResult preset;
    preset.SetMergedAuthStrategy(AuthStrategy::DENY);
    ctx->resultPromise->set_value(preset);  // 预置已完成
    ctx->resultPromiseSatisfied = true;  // 已满足 → 跳过
    ctx->mergedAuthStrategy = AuthStrategy::ALLOW;  // 若防重失效，原值会被改写为 ALLOW
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.SatisfyResultPromise(*ctx);
    // 防重失效时二次 set_value 会抛 future_error 或覆盖原值，两种情况本用例都会失败
    EXPECT_TRUE(ctx->resultPromiseSatisfied);
    auto future = ctx->resultPromise->get_future();
    EXPECT_EQ(future.wait_for(std::chrono::milliseconds(0)), ffrt::future_status::ready);
    EXPECT_EQ(future.get().GetMergedAuthStrategy(), AuthStrategy::DENY);  // 原值未被二次覆盖
}

HWTEST_F(AuthCoordinatorTest, SatisfyResultPromiseNormal001, TestSize.Level0)
{
    auto ctx = MakeRoutingContext(8003);
    ctx->resultPromise = std::make_shared<ffrt::promise<AuthResult>>();
    ctx->mergedAuthStrategy = AuthStrategy::DENY;
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.SatisfyResultPromise(*ctx);
    EXPECT_TRUE(ctx->resultPromiseSatisfied);
    auto future = ctx->resultPromise->get_future();
    EXPECT_EQ(future.wait_for(std::chrono::milliseconds(0)), ffrt::future_status::ready);
    EXPECT_EQ(future.get().GetMergedAuthStrategy(), AuthStrategy::DENY);
}

// ============== NotifyTimeoutResult ==============
// 覆盖 NotifyTimeoutResult 两分支: appInfo not found / found（含 cJSON+ReportAuthBlockResult）

HWTEST_F(AuthCoordinatorTest, NotifyTimeoutResultAppInfoNotFound001, TestSize.Level0)
{
    auto ctx = MakeRoutingContext(8101);
    // 不填 clientAppInfos → appIt == end → 早返回打 W 级日志
    auto &coordinator = AuthCoordinator::GetInstance();
    EXPECT_EQ(0u, ctx->clientAppInfos.count("no_such_client"));  // 前置锚定：该 client 确无 appInfo
    coordinator.NotifyTimeoutResult(*ctx, "no_such_client");
    // 分支终态：仅日志，无其他可观察副作用（reporter 在 UT 环境 dlopen 失败为 no-op，
    // 该前置由 auth_event_reporter_test 的 dlopen 断言锚定）
    SUCCEED();
}

HWTEST_F(AuthCoordinatorTest, NotifyTimeoutResultAppInfoFound001, TestSize.Level0)
{
    auto ctx = MakeRoutingContext(8102);
    ctx->clientAppInfos["c1"] = {8102, 8102, 1};
    ctx->eventContent = "{\"content\":\"timeout_evt\"}";
    ctx->beginTime = 1234567890;
    auto &coordinator = AuthCoordinator::GetInstance();
    EXPECT_EQ(1u, ctx->clientAppInfos.count("c1"));  // 前置锚定：appInfo 命中，进入 cJSON 组装+上报分支
    // AuthEventReporter 真实 dlopen 在 UT 环境下失败 → entry null → 早返回，不崩溃
    coordinator.NotifyTimeoutResult(*ctx, "c1");
    SUCCEED();
}

// ============== HandleTimeoutClient（补 appIt found 分支）==============

HWTEST_F(AuthCoordinatorTest, HandleTimeoutClientAppInfoFound001, TestSize.Level0)
{
    auto ctx = MakeRoutingContext(8201);
    ctx->clientAppInfos["c1"] = {8201, 8201, 99};  // appIt found → seqnum 取 appInfo.seqnum
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.HandleTimeoutClient(*ctx, "c1", AuthStrategy::DENY);
    EXPECT_EQ(ctx->clientResults["c1"], AuthStrategy::TIMEOUT);
    EXPECT_EQ(ctx->mergedAuthStrategy, AuthStrategy::DENY);
    EXPECT_TRUE(ctx->completed);
}

// ============== HandleTimeout（超时主链路，全程持 ctxMutex）==============

HWTEST_F(AuthCoordinatorTest, HandleTimeoutNullCtx001, TestSize.Level0)
{
    // 预置一个本会被超时处置的无关 ctx：null 调用不应处理它
    auto ctx = MakeRoutingContext(8300);
    ctx->clientTimeoutStrategies["c1"] = AuthStrategy::DENY;
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.HandleTimeout(nullptr);  // ctxPtr null → 早返回
    EXPECT_FALSE(ctx->completed);
    EXPECT_TRUE(ctx->clientResults.empty());
}

HWTEST_F(AuthCoordinatorTest, HandleTimeoutDenyClient001, TestSize.Level0)
{
    auto ctx = MakeRoutingContext(8301);
    ctx->clientTimeoutStrategies["c1"] = AuthStrategy::DENY;
    ctx->clientAppInfos["c1"] = {8301, 8301, 1};
    ctx->eventContent = "deny_timeout";
    ctx->beginTime = 1234567890;
    ctx->resultPromise = std::make_shared<ffrt::promise<AuthResult>>();
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.HandleTimeout(ctx);
    // DENY 超时 → mergedAuthStrategy=DENY, completed=true
    EXPECT_EQ(ctx->mergedAuthStrategy, AuthStrategy::DENY);
    EXPECT_TRUE(ctx->completed);
    EXPECT_TRUE(ctx->resultPromiseSatisfied);
    EXPECT_EQ(ctx->clientResults["c1"], AuthStrategy::TIMEOUT);
}

HWTEST_F(AuthCoordinatorTest, HandleTimeoutAllowAll001, TestSize.Level0)
{
    auto ctx = MakeRoutingContext(8302);
    ctx->clientTimeoutStrategies["c1"] = AuthStrategy::ALLOW;
    ctx->clientAppInfos["c1"] = {8302, 8302, 2};
    ctx->eventContent = "allow_timeout";
    ctx->beginTime = 1234567891;
    ctx->resultPromise = std::make_shared<ffrt::promise<AuthResult>>();
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.HandleTimeout(ctx);
    // 全部 ALLOW 超时 → mergedAuthStrategy=ALLOW（!completed 分支置 ALLOW+completed）
    EXPECT_EQ(ctx->mergedAuthStrategy, AuthStrategy::ALLOW);
    EXPECT_TRUE(ctx->completed);
    EXPECT_TRUE(ctx->resultPromiseSatisfied);
}

HWTEST_F(AuthCoordinatorTest, HandleTimeoutAlreadyReplied001, TestSize.Level0)
{
    auto ctx = MakeRoutingContext(8303);
    ctx->clientTimeoutStrategies["c1"] = AuthStrategy::DENY;
    ctx->clientResults["c1"] = AuthStrategy::ALLOW;  // 已回填 → alreadyReplied 跳过
    ctx->resultPromise = std::make_shared<ffrt::promise<AuthResult>>();
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.HandleTimeout(ctx);
    // 已回填的 client 不重复处理；completed 仍会被置（!completed 分支）
    EXPECT_TRUE(ctx->completed);
    EXPECT_EQ(ctx->mergedAuthStrategy, AuthStrategy::ALLOW);  // 走 !completed 置 ALLOW 路径
}

// ============== WaitForCompletion（用 g_forceFutureTimeout 触发超时分支）==============
// ffrt_inner.h mock: g_forceFutureTimeout=true 时 wait_for 强制返回 timeout → 进入 HandleTimeout 分支

HWTEST_F(AuthCoordinatorTest, WaitForCompletionNullCtx001, TestSize.Level0)
{
    // 预注册分片路由项：null ctx 早退发生在 erase 之前，路由表不应被误删
    auto &coordinator = AuthCoordinator::GetInstance();
    std::string key = AuthCoordinator::MakeSeqnumKey("c1", 1);
    size_t idx = AuthCoordinator::GetSeqnumShardIndex(key);
    auto keep = MakeRoutingContext(8405);
    {
        std::lock_guard<ffrt::mutex> lk(coordinator.seqnumShards_[idx].mutex);
        coordinator.seqnumShards_[idx].seqnumToCtx[key] = keep;
    }
    AuthResult result;
    std::vector<int64_t> seqnums = {1};
    std::vector<std::string> clientIds = {"c1"};
    coordinator.WaitForCompletion(nullptr, result, seqnums, clientIds);  // ctx null → 早返回
    {
        std::lock_guard<ffrt::mutex> lk(coordinator.seqnumShards_[idx].mutex);
        EXPECT_EQ(1u, coordinator.seqnumShards_[idx].seqnumToCtx.count(key));  // 路由表项保留
    }
}

HWTEST_F(AuthCoordinatorTest, WaitForCompletionNullPromise001, TestSize.Level0)
{
    auto ctx = MakeRoutingContext(8401);
    ctx->resultPromise = nullptr;  // null promise → 早返回（同 null ctx：早退于 erase）
    auto &coordinator = AuthCoordinator::GetInstance();
    std::string key = AuthCoordinator::MakeSeqnumKey("c2", 2);
    size_t idx = AuthCoordinator::GetSeqnumShardIndex(key);
    {
        std::lock_guard<ffrt::mutex> lk(coordinator.seqnumShards_[idx].mutex);
        coordinator.seqnumShards_[idx].seqnumToCtx[key] = ctx;
    }
    AuthResult result;
    std::vector<int64_t> seqnums = {2};
    std::vector<std::string> clientIds = {"c2"};
    coordinator.WaitForCompletion(ctx, result, seqnums, clientIds);
    {
        std::lock_guard<ffrt::mutex> lk(coordinator.seqnumShards_[idx].mutex);
        EXPECT_EQ(1u, coordinator.seqnumShards_[idx].seqnumToCtx.count(key));  // 路由表项保留
    }
}

HWTEST_F(AuthCoordinatorTest, WaitForCompletionTimeoutDeny001, TestSize.Level0)
{
    // 用 ffrt mock 的 g_forceFutureTimeout 强制 wait_for 返回 timeout → 进入 HandleTimeout 链路
    ffrt::g_forceFutureTimeout.store(true, std::memory_order_release);
    auto &coordinator = AuthCoordinator::GetInstance();
    auto ctx = MakeRoutingContext(8402);
    ctx->clientTimeoutStrategies["c1"] = AuthStrategy::DENY;
    ctx->clientAppInfos["c1"] = {8402, 8402, 100};
    ctx->eventContent = "wait_timeout_deny";
    ctx->beginTime = 1234567892;
    ctx->resultPromise = std::make_shared<ffrt::promise<AuthResult>>();
    // 注册到分片，让 WaitForCompletion 末尾的 erase 路径能命中
    std::string key = AuthCoordinator::MakeSeqnumKey("c1", 100);
    size_t idx = AuthCoordinator::GetSeqnumShardIndex(key);
    {
        std::lock_guard<ffrt::mutex> lk(coordinator.seqnumShards_[idx].mutex);
        coordinator.seqnumShards_[idx].seqnumToCtx[key] = ctx;
    }
    AuthResult result;
    std::vector<int64_t> seqnums = {100};
    std::vector<std::string> clientIds = {"c1"};
    coordinator.WaitForCompletion(ctx, result, seqnums, clientIds);
    ffrt::g_forceFutureTimeout.store(false, std::memory_order_release);
    // 超时 DENY → mergedAuthStrategy=DENY
    EXPECT_EQ(result.GetMergedAuthStrategy(), AuthStrategy::DENY);
    EXPECT_EQ(ctx->mergedAuthStrategy, AuthStrategy::DENY);
    // 清理（WaitForCompletion 应已 erase，但兜底）
    {
        std::lock_guard<ffrt::mutex> lk(coordinator.seqnumShards_[idx].mutex);
        coordinator.seqnumShards_[idx].seqnumToCtx.erase(key);
    }
}

HWTEST_F(AuthCoordinatorTest, WaitForCompletionTimeoutAllow001, TestSize.Level0)
{
    ffrt::g_forceFutureTimeout.store(true, std::memory_order_release);
    auto ctx = MakeRoutingContext(8403);
    ctx->clientTimeoutStrategies["c1"] = AuthStrategy::ALLOW;
    ctx->clientAppInfos["c1"] = {8403, 8403, 101};
    ctx->eventContent = "wait_timeout_allow";
    ctx->beginTime = 1234567893;
    ctx->resultPromise = std::make_shared<ffrt::promise<AuthResult>>();
    AuthResult result;
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.WaitForCompletion(ctx, result, {}, {});  // 空 seqnums → 跳过 erase 循环
    ffrt::g_forceFutureTimeout.store(false, std::memory_order_release);
    // 全部 ALLOW 超时 → mergedAuthStrategy=ALLOW
    EXPECT_EQ(result.GetMergedAuthStrategy(), AuthStrategy::ALLOW);
}

HWTEST_F(AuthCoordinatorTest, WaitForCompletionReady001, TestSize.Level0)
{
    // g_forceFutureTimeout=false → wait_for 真实返回 ready（promise 已 set_value）
    ffrt::g_forceFutureTimeout.store(false, std::memory_order_release);
    auto ctx = MakeRoutingContext(8404);
    ctx->resultPromise = std::make_shared<ffrt::promise<AuthResult>>();
    ctx->mergedAuthStrategy = AuthStrategy::DENY;
    ctx->resultPromiseSatisfied = true;
    // 提前 set_value 让 wait_for 返回 ready
    AuthResult preset;
    preset.SetMergedAuthStrategy(AuthStrategy::DENY);
    ctx->resultPromise->set_value(preset);
    AuthResult result;
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.WaitForCompletion(ctx, result, {}, {});
    // ready 路径 → 不调 HandleTimeout，直接 BuildAuthResult
    EXPECT_EQ(result.GetMergedAuthStrategy(), AuthStrategy::DENY);
}

// ============== ProcessAuthResultAsync（ffrt::submit 异步链路）==============
// 用 g_forceFutureTimeout 让异步任务的 WaitForCompletion 进入超时分支

HWTEST_F(AuthCoordinatorTest, ProcessAuthResultAsyncNoClient001, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    sptr<IRemoteObject> providerRemote = nullptr;
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.CreateAuthProvider(8501, 8501, cb, "svc_async", providerRemote);
    auto *provider = static_cast<AuthProviderSessionService *>(providerRemote.GetRefPtr());

    // 无订阅 client → dispatchResult.seqnums 为空 → 默认 ALLOW，经 NotifyAuthResult 投递给 resultCallback。
    // 用条件变量等异步链完成，替代固定 sleep（既不 flaky 又把“结果确实投递”变成确定性断言）
    std::mutex doneMtx;
    std::condition_variable doneCv;
    bool done = false;
    EXPECT_CALL(*cb, SendRequest(_, _, _, _))
        .WillOnce(Invoke([&doneMtx, &doneCv, &done](uint32_t, MessageParcel &, MessageParcel &,
            MessageOption &) {
            {
                std::lock_guard<std::mutex> lk(doneMtx);
                done = true;
            }
            doneCv.notify_all();
            return SUCCESS;
        }));
    AuthEventInfo event(8501, "v1", "content");
    coordinator.ProcessAuthResultAsync(provider, event, cb);
    {
        std::unique_lock<std::mutex> lk(doneMtx);
        EXPECT_TRUE(doneCv.wait_for(lk, std::chrono::seconds(2), [&done] { return done; }));
    }
    testing::Mock::VerifyAndClearExpectations(cb.GetRefPtr());  // 本用例内同步校验：恰一次投递
    EXPECT_TRUE(provider->IsValid());
    coordinator.DestroyAuthProvider(provider);
}

// ============== RequestAuthResult 补充分支 ==============

HWTEST_F(AuthCoordinatorTest, RequestAuthResultNullProvider001, TestSize.Level0)
{
    auto &coordinator = AuthCoordinator::GetInstance();
    AuthEventInfo event(8601, "v1", "content");
    int32_t ret = coordinator.RequestAuthResult(nullptr, event, nullptr);
    EXPECT_EQ(ret, BAD_PARAM);
}

HWTEST_F(AuthCoordinatorTest, RequestAuthResultProviderNotFound001, TestSize.Level0)
{
    // provider 不在 providerSessions_ 集合 → FindProviderLocked 返回 end
    auto cb = CreateRemoteObject();
    auto orphan = new AuthProviderSessionService(8602, 8602, "orphan", cb);
    // TryIncrementActiveRequest 先通过（计数+1），但锁内 FindProviderLocked 找不到 → 回滚计数
    AuthEventInfo event(8602, "v1", "content");
    auto &coordinator = AuthCoordinator::GetInstance();
    int32_t ret = coordinator.RequestAuthResult(orphan, event, nullptr);
    EXPECT_EQ(ret, BAD_PARAM);
    delete orphan;
}

// ============== RequestAuthResult 事件归属校验（fail-closed） ==============
// 契约：provider 仅可对配置中声明归属本 serviceId 的事件发起授权请求；
// 事件未配置 / 配置未声明归属 serviceId / 归属不符 → BAD_PARAM 且并发配额回滚无泄漏。

HWTEST_F(AuthCoordinatorTest, RequestAuthResultEventNotConfigured001, TestSize.Level0)
{
    // 事件不在配置表（GetEventConfig 失败）→ 拒绝受理
    auto cb = CreateRemoteObject();
    sptr<IRemoteObject> providerRemote = nullptr;
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.CreateAuthProvider(8700, 8700, cb, "svc", providerRemote);
    auto *provider = static_cast<AuthProviderSessionService *>(providerRemote.GetRefPtr());
    AuthEventInfo event(8701, "v1", "content");
    EXPECT_CALL(ConfigDataManager::GetInstance(), GetEventConfig(event.GetEventId(), _))
        .WillOnce(Return(false));
    int32_t ret = coordinator.RequestAuthResult(provider, event, nullptr);
    EXPECT_EQ(ret, BAD_PARAM);
    EXPECT_EQ(0u, provider->GetActiveRequestCount());  // 拒绝路径并发配额已回滚，无泄漏
}

HWTEST_F(AuthCoordinatorTest, RequestAuthResultEventServiceIdMismatch001, TestSize.Level0)
{
    // 事件配置归属其他 serviceId → 跨服务事件伪造，拒绝受理
    auto cb = CreateRemoteObject();
    sptr<IRemoteObject> providerRemote = nullptr;
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.CreateAuthProvider(8710, 8710, cb, "svc", providerRemote);
    auto *provider = static_cast<AuthProviderSessionService *>(providerRemote.GetRefPtr());
    AuthEventInfo event(8711, "v1", "content");
    EventCfg cfg {};
    cfg.serviceId = "other_svc";  // 与 provider 注册的 "svc" 不符
    EXPECT_CALL(ConfigDataManager::GetInstance(), GetEventConfig(event.GetEventId(), _))
        .WillOnce(DoAll(SetArgReferee<1>(cfg), Return(true)));
    int32_t ret = coordinator.RequestAuthResult(provider, event, nullptr);
    EXPECT_EQ(ret, BAD_PARAM);
    EXPECT_EQ(0u, provider->GetActiveRequestCount());
}

HWTEST_F(AuthCoordinatorTest, RequestAuthResultEventServiceIdEmpty001, TestSize.Level0)
{
    // 配置未声明归属 serviceId（字段缺失）→ fail-closed 拒绝，任何 provider 均不可发布
    auto cb = CreateRemoteObject();
    sptr<IRemoteObject> providerRemote = nullptr;
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.CreateAuthProvider(8720, 8720, cb, "svc", providerRemote);
    auto *provider = static_cast<AuthProviderSessionService *>(providerRemote.GetRefPtr());
    AuthEventInfo event(8721, "v1", "content");
    EventCfg cfg {};  // serviceId 为空
    EXPECT_CALL(ConfigDataManager::GetInstance(), GetEventConfig(event.GetEventId(), _))
        .WillOnce(DoAll(SetArgReferee<1>(cfg), Return(true)));
    int32_t ret = coordinator.RequestAuthResult(provider, event, nullptr);
    EXPECT_EQ(ret, BAD_PARAM);
    EXPECT_EQ(0u, provider->GetActiveRequestCount());
}

HWTEST_F(AuthCoordinatorTest, RequestAuthResultEventOwnershipMatch001, TestSize.Level0)
{
    // 事件配置归属本 provider（serviceId 一致）→ 正常受理进入路由
    auto cb = CreateRemoteObject();
    sptr<IRemoteObject> providerRemote = nullptr;
    auto &coordinator = AuthCoordinator::GetInstance();
    coordinator.CreateAuthProvider(8730, 8730, cb, "svc", providerRemote);
    auto *provider = static_cast<AuthProviderSessionService *>(providerRemote.GetRefPtr());
    AuthEventInfo event(8731, "v1", "content");
    EventCfg cfg {};
    cfg.serviceId = "svc";  // 与 provider 注册的 "svc" 一致
    EXPECT_CALL(ConfigDataManager::GetInstance(), GetEventConfig(event.GetEventId(), _))
        .WillOnce(DoAll(SetArgReferee<1>(cfg), Return(true)));
    int32_t ret = coordinator.RequestAuthResult(provider, event, nullptr);
    EXPECT_EQ(ret, SUCCESS);
}

// 回填边界契约：SetAuthResult 的 content/metadata 守卫与 provider 链路 AUTH_EVENT_CONTENT_MAX_LEN
// 同口径（provider content 经 PushEventsToClients 推送原样到达 client，回填守卫不得比
// requestAuthResult 入口更严）。上限为闭区间：取上限受理、超上限拒绝。
HWTEST_F(AuthCoordinatorTest, SetAuthResultContentBoundary001, TestSize.Level0)
{
    auto cb = CreateRemoteObject();
    auto &manager = AuthEventSubscribeManager::GetInstance();
    CreateClientParams params;
    params.callerPid = 7170;
    params.callerUid = 7170;
    params.timeoutAllowFlag = 1;
    params.defaultTimeoutMs = TEST_DEFAULT_TIMEOUT_MS;
    params.callback = cb;
    sptr<IRemoteObject> sessionRemote = nullptr;
    ASSERT_EQ(manager.CreateAuthEventClient(params, sessionRemote), SUCCESS);
    auto *session = static_cast<AuthEventSessionService *>(sessionRemote.GetRefPtr());
    ASSERT_NE(session, nullptr);
    constexpr int64_t boundaryEventId = 7171;
    // 超上限（10241）：守卫拒绝
    AuthEvent overLimit(boundaryEventId, std::string(AUTH_EVENT_CONTENT_MAX_LEN + 1, 'a'));
    EXPECT_EQ(BAD_PARAM, manager.SetAuthResult(session, overLimit, 1));
    // 取上限（10240，与 provider content 同口径）：受理。回填无路由 ctx 属预期
    //（coordinator 返回 NOT_FOUND 仅打日志），守卫通过即 SUCCESS
    AuthEvent atLimit(boundaryEventId, std::string(AUTH_EVENT_CONTENT_MAX_LEN, 'a'));
    EXPECT_EQ(SUCCESS, manager.SetAuthResult(session, atLimit, 1));
}

#endif // SECURITY_GUARD_AUTH_EVENT_ENABLE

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

#include <fuzzer/FuzzedDataProvider.h>
#include <chrono>
#include <memory>
#include <string>
#include <thread>

#include "auth_coordinator_fuzzer.h"

#define private public
#define protected public
#include "auth_coordinator.h"
#include "auth_event_info.h"
#include "auth_event_session_service.h"
#include "auth_event_subscribe_manager.h"
#include "auth_provider_session_service.h"
#include "auth_strategy.h"
#include "security_event_query_callback_proxy.h"
#include "security_guard_define.h"
#undef private
#undef protected

#ifdef SECURITY_GUARD_AUTH_EVENT_ENABLE
using namespace OHOS;
using namespace OHOS::Security;
using namespace OHOS::Security::SecurityGuard;

namespace {
class FuzzRemoteObject final : public IRemoteObject {
public:
    FuzzRemoteObject() : IRemoteObject(u"") {}
    int32_t GetObjectRefCount() { return 0; }
    int SendRequest(uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option) { return 0; }
    bool AddDeathRecipient(const sptr<DeathRecipient> &recipient) { return true; }
    bool RemoveDeathRecipient(const sptr<DeathRecipient> &recipient) { return true; }
    int Dump(int fd, const std::vector<std::u16string> &args) { return 0; }
};
}  // namespace

bool AuthCoordinatorFuzzTest(const uint8_t *data, size_t size)
{
    if (size == 0) {
        return true;
    }
    FuzzedDataProvider fdp(data, size);
    pid_t callerPid = static_cast<pid_t>(fdp.ConsumeIntegral<int32_t>());
    int32_t callerUid = fdp.ConsumeIntegral<int32_t>();
    int64_t eventId = fdp.ConsumeIntegral<int64_t>();
    std::string serviceId = fdp.ConsumeRandomLengthString(64);
    std::string content = fdp.ConsumeRandomLengthString(256);
    int32_t authStrategy = fdp.ConsumeIntegral<int32_t>();
    // 随机开关: 触发 ffrt mock 的超时分支（避免每次等 400ms，并确定性覆盖超时主链路）
    bool forceTimeout = fdp.ConsumeBool();
    // 随机开关: 是否构造有效 session 覆盖 SetAuthResult 主链路（FindRoutingContext 命中 + RecordClientResult）
    bool setupValidSession = fdp.ConsumeBool();
    // 随机开关: 是否构造订阅 client 覆盖 RequestAuthResult 有 client 路径（sentClientCount>0 → WaitForCompletion）
    bool setupSubscribedClient = fdp.ConsumeBool();

    // 设置 ffrt mock 超时开关: true 时 wait_for 立即返回 timeout → 覆盖 HandleTimeout 全链路
    ffrt::g_forceFutureTimeout.store(forceTimeout, std::memory_order_release);

    sptr<IRemoteObject> cb(new (std::nothrow) FuzzRemoteObject());
    if (cb == nullptr) {
        ffrt::g_forceFutureTimeout.store(false, std::memory_order_release);
        return true;
    }

    auto &coordinator = AuthCoordinator::GetInstance();
    auto &manager = AuthEventSubscribeManager::GetInstance();
    // 清理上次 fuzz 残留
    {
        std::lock_guard<ffrt::mutex> lock(coordinator.mutex_);
        coordinator.providerSessions_.clear();
        for (auto &shard : coordinator.seqnumShards_) {
            shard.seqnumToCtx.clear();
        }
    }
    {
        std::lock_guard<ffrt::mutex> mlock(manager.mutex_);
        manager.sessions_.clear();
        manager.authResults_.clear();
        manager.allowedUids_.clear();
    }

    // fuzz CreateAuthProvider
    sptr<IRemoteObject> providerRemote = nullptr;
    int32_t ret = coordinator.CreateAuthProvider(callerPid, callerUid, cb, serviceId, providerRemote);

    // 可选: 构造订阅 client，覆盖 RequestAuthResult 有 client 路径（sentClientCount>0 → WaitForCompletion 主链路）
    AuthEventSessionService *subscribedSession = nullptr;
    if (setupSubscribedClient) {
        CreateClientParams cp;
        cp.callerPid = callerPid;
        cp.callerUid = callerUid;
        cp.timeoutAllowFlag = fdp.ConsumeBool() ? 1 : 0;
        cp.defaultTimeoutMs = 400;
        cp.callback = cb;
        cp.bundleName = "fuzz_bundle";
        sptr<IRemoteObject> sessionRemote = nullptr;
        if (manager.CreateAuthEventClient(cp, sessionRemote) == SUCCESS && sessionRemote != nullptr) {
            auto *session = static_cast<AuthEventSessionService *>(sessionRemote.GetRefPtr());
            if (session != nullptr) {
                session->GetEventIds().insert(eventId);
                session->RegisterEventService(eventId, serviceId);
                subscribedSession = session;
            }
        }
    }

    if (ret == SUCCESS && providerRemote != nullptr) {
        auto *provider = static_cast<AuthProviderSessionService *>(providerRemote.GetRefPtr());
        // fuzz RequestAuthResult（有/无订阅 client 两条路径均覆盖）
        // 有订阅 client: sentClientCount>0 → WaitForCompletion → 超时(g_forceTimeout)/ready 分支
        // 无订阅 client: sentClientCount==0 → 默认 ALLOW → NotifyAuthResult
        AuthEventInfo eventInfo(eventId, "v1", content);
        int32_t reqRet = coordinator.RequestAuthResult(provider, eventInfo, cb);
        (void)reqRet;
        // 等待 ffrt 异步任务完成（g_forceFutureTimeout=true 时立即返回；false 时等真实 400ms）
        std::this_thread::sleep_for(std::chrono::milliseconds(forceTimeout ? 50 : 450));
        // fuzz DestroyAuthProvider
        coordinator.DestroyAuthProvider(provider);
    }

    // fuzz SetAuthResult 有效 session 路径（构造 ctx 注册到分片 → 覆盖 FindRoutingContext 命中 + RecordClientResult + DENY/ALLOW）
    if (setupValidSession && subscribedSession != nullptr) {
        std::string clientId = subscribedSession->GetClientId();
        int64_t seqnum = static_cast<int64_t>(fdp.ConsumeIntegral<int64_t>());
        auto ctx = std::make_shared<AuthCoordinator::RoutingContext>();
        ctx->eventId = eventId;
        ctx->eventContent = content;
        ctx->beginTime = fdp.ConsumeIntegral<int64_t>();
        ctx->sentClientCount = 1;
        ctx->clientPromises[clientId] = std::make_shared<ffrt::promise<AuthStrategy>>();
        ctx->clientTimeoutStrategies[clientId] =
            fdp.ConsumeBool() ? AuthStrategy::DENY : AuthStrategy::ALLOW;
        ctx->clientAppInfos[clientId] = {callerPid, callerUid, seqnum};
        std::string key = AuthCoordinator::MakeSeqnumKey(clientId, seqnum);
        size_t idx = AuthCoordinator::GetSeqnumShardIndex(key);
        {
            std::lock_guard<ffrt::mutex> lk(coordinator.seqnumShards_[idx].mutex);
            coordinator.seqnumShards_[idx].seqnumToCtx[key] = ctx;
        }
        // 覆盖 SetAuthResult session 非空 + ctx 命中路径（RecordClientResult + EvaluateStrictPolicy）
        AuthEvent setEvent(eventId, content);
        setEvent.SetSeqnum(seqnum);
        int32_t strategy = fdp.ConsumeBool() ? static_cast<int32_t>(AuthStrategy::DENY)
                                             : static_cast<int32_t>(AuthStrategy::ALLOW);
        coordinator.SetAuthResult(subscribedSession, setEvent, strategy);
        // 清理
        {
            std::lock_guard<ffrt::mutex> lk(coordinator.seqnumShards_[idx].mutex);
            coordinator.seqnumShards_[idx].seqnumToCtx.erase(key);
        }
    }

    // fuzz SetAuthResult null session 路径（BAD_PARAM 早返回）
    AuthEvent event(eventId, content);
    coordinator.SetAuthResult(nullptr, event, authStrategy);

    // fuzz NotifyClientStatusChanged（PR #543: 按 serviceId 过滤 → 匹配/不匹配两分支）
    coordinator.NotifyClientStatusChanged(content);

    // fuzz IsProviderAllowed（真实 libaccesstoken_sdk → 靠测试进程真实 token 覆盖 native 路径；
    // HAP/TOKEN_INVALID/permission-denied 分支由 UT 的 gmock 确定性覆盖）
    AuthCoordinator::IsProviderAllowed();

    // 恢复 ffrt mock 开关，避免影响后续用例
    ffrt::g_forceFutureTimeout.store(false, std::memory_order_release);
    return true;
}
#else
bool AuthCoordinatorFuzzTest(const uint8_t *data, size_t size)
{
    return true;
}
#endif

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    AuthCoordinatorFuzzTest(data, size);
    return 0;
}

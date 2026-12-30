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

#include "auth_coordinator.h"

#ifdef SECURITY_GUARD_AUTH_EVENT_ENABLE

#include <algorithm>
#include <cinttypes>
#include <chrono>
#include <string>

#include "cJSON.h"

#include "accesstoken_kit.h"
#include "auth_event_device_info.h"
#include "auth_event_reporter.h"
#include "auth_event_statistics.h"
#include "auth_event_subscribe_manager.h"
#include "auth_provider_callback_proxy.h"
#include "auth_provider_session_service.h"
#include "auth_result_callback_proxy.h"
#include "config_data_manager.h"
#include "i_auth_event_callback.h"
#include "i_auth_result_callback.h"
#include "ipc_skeleton.h"
#include "security_guard_define.h"
#include "security_guard_log.h"
#include "security_guard_utils.h"
#include "tokenid_kit.h"
#include "ffrt_inner.h"

namespace OHOS::Security::SecurityGuard {
// 组合 key: clientId + "_" + seqnum（seqnum per-client 递增，需组合 key 避免冲突）
std::string AuthCoordinator::MakeSeqnumKey(const std::string &clientId, int64_t seqnum)
{
    return clientId + "_" + std::to_string(seqnum);
}

// P1-3: 按 hash(seqnumKey) 分片，不同 request 的 SetAuthResult 分散到不同分片锁
size_t AuthCoordinator::GetSeqnumShardIndex(const std::string &seqnumKey)
{
    return std::hash<std::string>{}(seqnumKey) % SEQNUM_SHARD_COUNT;
}

AuthCoordinator::AuthCoordinator() {}

AuthCoordinator::~AuthCoordinator() {}

AuthCoordinator& AuthCoordinator::GetInstance()
{
    static AuthCoordinator instance;
    return instance;
}

// Provider 接入校验: 1.权限校验(无权限→201) 2.系统应用校验(非系统应用→202)
int32_t AuthCoordinator::IsProviderAllowed()
{
    auto callerToken = IPCSkeleton::GetCallingTokenID();
    // 先校验权限(201) — native SA 和 HAP 都需满足
    int32_t result = Security::AccessToken::AccessTokenKit::VerifyAccessToken(callerToken,
        AUTH_SERVICE_ACCESS_PERMISSION);
    if (result != Security::AccessToken::PermissionState::PERMISSION_GRANTED) {
        SGLOGE("permission denied");
        return NO_PERMISSION;
    }
    auto tokenType = Security::AccessToken::AccessTokenKit::GetTokenTypeFlag(callerToken);
    // native 系统SA: 有权限即放行（系统应用校验仅适用于 HAP）
    if (tokenType == Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE) {
        SGLOGI("native token with permission allowed");
        return SUCCESS;
    }
    // HAP 应用: 再校验系统应用(202)
    if (tokenType == Security::AccessToken::ATokenTypeEnum::TOKEN_HAP) {
        uint64_t fullTokenId = IPCSkeleton::GetCallingFullTokenID();
        if (!Security::AccessToken::TokenIdKit::IsSystemAppByFullTokenID(fullTokenId)) {
            SGLOGE("not system app");
            return NO_SYSTEMCALL;
        }
        SGLOGI("HAP token permission granted and is system app");
        return SUCCESS;
    }
    SGLOGE("invalid token type denied");
    return NO_PERMISSION;
}

// 验收: Provider 配额校验（1/进程、16/设备）
int32_t AuthCoordinator::CheckProviderQuotaLocked(pid_t callerPid) const
{
    if (providerSessions_.size() >= MAX_AUTH_PROVIDER_SIZE) {
        SGLOGE("provider exceed global limit, count=%{public}zu", providerSessions_.size());
        return AUTH_PROVIDER_EXCEED_GLOBAL_LIMIT;
    }
    size_t processCount = 0;
    for (const auto &item : providerSessions_) {
        if (item != nullptr && item->GetPid() == callerPid) {
            ++processCount;
        }
    }
    if (processCount >= MAX_AUTH_PROVIDER_SIZE_ONE_PROCESS) {
        SGLOGE("provider exceed process limit, pid=%{private}d, count=%{public}zu",
            static_cast<int32_t>(callerPid), processCount);
        return AUTH_PROVIDER_EXCEED_PROCESS_LIMIT;
    }
    return SUCCESS;
}

std::set<sptr<AuthProviderSessionService>>::iterator AuthCoordinator::FindProviderLocked(
    AuthProviderSessionService *provider)
{
    return std::find_if(providerSessions_.begin(), providerSessions_.end(),
        [provider](const sptr<AuthProviderSessionService> &item) { return item.GetRefPtr() == provider; });
}

void AuthCoordinator::RemoveProviderLocked(const sptr<AuthProviderSessionService> &provider)
{
    providerSessions_.erase(provider);
}

// 验收: Provider 创建会话
// 流程: 权限校验 → 回调判空 → 同 cb 重复检查 → 配额检查 → 创建会话对象 → 登记集合 → DeathRecipient → 通知状态
// 异步返回: 接口同步验证服务接入权限，完成后异步返回会话标识给 sg kit，sg kit 异步返回给事件提供者
int32_t AuthCoordinator::CreateAuthProvider(pid_t callerPid, int32_t callerUid,
    const sptr<IRemoteObject> &callback, const std::string &serviceId, sptr<IRemoteObject> &providerRemote)
{
    SGLOGI("CreateAuthProvider, serviceId=%{public}s, pid=%{private}d", serviceId.c_str(),
        static_cast<int32_t>(callerPid));
    if (callback == nullptr) {
        SGLOGE("callback is null");
        return BAD_PARAM;
    }
    sptr<AuthProviderSessionService> provider {};
    sptr<AuthProviderSessionDeathRecipient> recipient {};
    {
        std::lock_guard<ffrt::mutex> lock(mutex_);
        int32_t code = CheckProviderQuotaLocked(callerPid);
        if (code != SUCCESS) {
            return code;
        }
        for (const auto &item : providerSessions_) {
            if (item != nullptr && item->GetCallback() == callback) {
                SGLOGE("callback already has provider");
                return BAD_PARAM;
            }
        }
        provider = new (std::nothrow) AuthProviderSessionService(callerPid, callerUid, serviceId, callback);
        if (provider == nullptr) {
            SGLOGE("new provider fail");
            return AUTH_PROVIDER_INTERNAL_ERROR;
        }
        // 持锁创建并挂接 recipient 后再入集合：保证集合内的 provider 一律已带 recipient，
        // 消除"已入集合但成员未设置"的发布窗口（销毁路径并发 Take/Get 时不会读到空）
        recipient = new (std::nothrow) AuthProviderSessionDeathRecipient(provider);
        if (recipient == nullptr) {
            SGLOGE("new death recipient fail");
            return AUTH_PROVIDER_INTERNAL_ERROR;
        }
        provider->SetDeathRecipient(recipient);
        providerSessions_.insert(provider);
    }
    // AddDeathRecipient 涉及 binder 注册，放锁外执行；失败则回滚会话与成员引用
    if (!callback->AddDeathRecipient(recipient)) {
        SGLOGE("add death recipient fail");
        std::lock_guard<ffrt::mutex> lock(mutex_);
        RemoveProviderLocked(provider);
        provider->TakeDeathRecipient();
        return AUTH_PROVIDER_INTERNAL_ERROR;
    }
    providerRemote = provider;
    SGLOGI("create auth provider success, serviceId=%{public}s, pid=%{private}d",
        serviceId.c_str(), static_cast<int32_t>(callerPid));
    // 新 provider 上线：只通知自己，下发当前订阅了该 serviceId 的全量 client 列表
    NotifyClientStatusChanged(serviceId);
    return SUCCESS;
}

// Provider 销毁（幂等，返回 void）
void AuthCoordinator::DestroyAuthProvider(AuthProviderSessionService *provider)
{
    if (provider == nullptr) {
        return;
    }
    SGLOGI("DestroyAuthProvider, serviceId=%{public}s, pid=%{private}d", provider->GetServiceId().c_str(),
        static_cast<int32_t>(provider->GetPid()));
    sptr<AuthProviderSessionService> keepAlive = nullptr;
    {
        std::lock_guard<ffrt::mutex> lock(mutex_);
        auto iter = FindProviderLocked(provider);
        if (iter == providerSessions_.end()) {
            SGLOGE("provider not found");
            return;
        }
        keepAlive = *iter;  // 持有引用防止提前析构
        (*iter)->MarkInvalid();
        RemoveProviderLocked(*iter);
    }
    // 先 Take（take-once）再摘除注册：与 OnRemoteDied→RemoveProvider 并发时仅一方能取到非空
    // recipient，成员槽位的强引用只递减一次，避免 double-DecRef 使 recipient 提前析构（UAF）
    sptr<IRemoteObject> callback = keepAlive->GetCallback();
    sptr<IRemoteObject::DeathRecipient> recipient = keepAlive->TakeDeathRecipient();
    if (callback != nullptr && recipient != nullptr) {
        callback->RemoveDeathRecipient(recipient);
    }
    SGLOGI("destroy auth provider success, pid=%{private}d", static_cast<int32_t>(keepAlive->GetPid()));
    // provider 销毁只影响自己，不通知其他 provider
}

void AuthCoordinator::RemoveProvider(const sptr<AuthProviderSessionService> &provider)
{
    if (provider == nullptr) {
        return;
    }
    SGLOGW("provider died, cleaning session, pid=%{private}d", static_cast<int32_t>(provider->GetPid()));
    {
        std::lock_guard<ffrt::mutex> lock(mutex_);
        provider->MarkInvalid();
        RemoveProviderLocked(provider);
    }
    // 取走强引用，由返回的临时 sptr 析构统一递减：与 Destroy 路径并发时仅一方取到非空值，
    // 成员槽位只递减一次（take-once）；recipient 持 provider 为 wptr，不存在循环引用
    provider->TakeDeathRecipient();
    // provider 死亡只影响自己，不通知其他 provider
}

// 降级客户端: 生成 per-client seqnum 赋值到 AuthEvent.seqnum，通知该客户端
// metadata 不在此填充，由消费方（另一仓）解析 seqnum 后自行塞入 metadata
void AuthCoordinator::NotifyDegradedClient(const AuthEventInfo &eventInfo, AuthEventSessionService *session)
{
    std::string clientId = session->GetClientId();
    int64_t seqnum = session->GenerateSeqnum();
    SGLOGI("notify degraded client, eventId=%{public}" PRId64 ", clientId=%{public}s, seqnum=%{public}" PRId64,
        eventInfo.GetEventId(), clientId.c_str(), seqnum);
    AuthEvent event(eventInfo.GetEventId(), eventInfo.GetContent());
    event.SetSeqnum(seqnum);
    event.SetStatus(static_cast<int32_t>(AuthEventStatus::DEGRADED));
    // userId/deviceId 由本模块 AuthEventDeviceInfo 获取，version 由 Provider 经 AuthEventInfo 传入，
    // date 为推送时本地生成的事件时间（yyyyMMddHHmmSS，与通知类事件同格式）
    event.SetVersion(eventInfo.GetVersion());
    event.SetUserId(AuthEventDeviceInfo::GetInstance().GetUserId());
    event.SetDeviceId(AuthEventDeviceInfo::GetInstance().GetDeviceId());
    event.SetDate(SecurityGuardUtils::GetDate());
    auto proxy = iface_cast<IAuthEventCallback>(session->GetCallback());
    if (proxy == nullptr) {
        SGLOGE("degraded client callback proxy is null, eventId=%{public}" PRId64 ", clientId=%{public}s"
            ", seqnum=%{public}" PRId64, eventInfo.GetEventId(), clientId.c_str(), seqnum);
        return;
    }
    int32_t ret = proxy->OnAuthEvent(event, seqnum);
    if (ret != SUCCESS) {
        SGLOGE("degraded client OnAuthEvent failed, eventId=%{public}" PRId64 ", clientId=%{public}s"
            ", seqnum=%{public}" PRId64 ", ret=%{public}d", eventInfo.GetEventId(), clientId.c_str(), seqnum, ret);
    }
    SGLOGD("degraded client notified, seqnum=%{public}" PRId64, seqnum);
}

// 正常客户端: 生成 seqnum + 用 clientId 初始化计数 + 记录 seqnumKey→ctx 分片索引
// 入参收拢到 DispatchParams，避免超过 5 个入参
void AuthCoordinator::RegisterNormalClient(const DispatchParams &params, AuthEventSessionService *session,
    std::vector<std::pair<sptr<IRemoteObject>, AuthStrategy>> &targets)
{
    std::string clientId = session->GetClientId();
    AuthStrategy timeoutStrategy = session->GetTimeoutStrategy();
    // atomic 递增: 递增本身在键发布前完成（发布前 ctx 对回填路径不可见），但 ffrt 侧
    // dispatch 后存在锁外读取（日志），与 binder 回填路径的锁内递减并发，故计数须为原子
    params.ctx.sentClientCount++;
    if (timeoutStrategy == AuthStrategy::DENY) {
        params.ctx.defaultDenyCount++;
    }
    int64_t seqnum = session->GenerateSeqnum();
    params.result.seqnums.push_back(seqnum);
    params.result.clientIds.push_back(clientId);
    SGLOGI("register normal client, eventId=%{public}" PRId64
        ", seqnum=%{public}" PRId64 ", clientId=%{public}s, timeoutStrategy=%{public}d",
        params.eventInfo.GetEventId(), seqnum, clientId.c_str(),
        static_cast<int32_t>(timeoutStrategy));
    {
        std::lock_guard<ffrt::mutex> lk(params.ctx.ctxMutex);
        // M12: 记录 per-client 应用信息，供超时 HA 打点；与 clientTimeoutStrategies 同入锁写：
        // clientAppInfos 会被回填/超时路径（ReportDenyResult/HandleTimeout）在 ctxMutex 内
        // 读取，锁外写会构成 map 并发读写（数据竞争）
        params.ctx.clientAppInfos[clientId] = {session->GetPid(), session->GetUid(), seqnum};
        params.ctx.clientTimeoutStrategies[clientId] = timeoutStrategy;
    }
    // 分片路由键不在此时写入：统一延后到 DispatchEventToClients 注册循环完成后发布。
    // 若逐 client 发布，后续 client 注册（计数递增/map 写入）期间，已发布 client 即可经
    // FindRoutingContext 访问 ctx，与注册循环的写入并发（数据竞争/聚合提前完成）
    targets.emplace_back(session->GetCallback(), timeoutStrategy);
}

// 推送 OnAuthEvent: 把 seqnum 赋值到 AuthEvent.seqnum
// metadata 不在此填充，由消费方（另一仓）解析 seqnum 后自行塞入 metadata
void AuthCoordinator::PushEventsToClients(const AuthEventInfo &eventInfo,
    const std::vector<std::pair<sptr<IRemoteObject>, AuthStrategy>> &targets,
    const DispatchResult &result)
{
    SGLOGI("push events to clients, eventId=%{public}" PRId64 ", count=%{public}zu",
        eventInfo.GetEventId(), targets.size());
    // userId/deviceId 由本模块 AuthEventDeviceInfo 获取，version 由 Provider 经 AuthEventInfo 传入，
    // date 为推送时本地生成的事件时间（yyyyMMddHHmmSS，与通知类事件同格式），本请求所有事件共用
    int32_t userId = AuthEventDeviceInfo::GetInstance().GetUserId();
    std::string deviceId = AuthEventDeviceInfo::GetInstance().GetDeviceId();
    std::string date = SecurityGuardUtils::GetDate();
    size_t pushFailed = 0;
    for (size_t i = 0; i < targets.size() && i < result.seqnums.size() && i < result.clientIds.size(); ++i) {
        AuthEventStatistics::GetInstance().IncrementDispatch(eventInfo.GetEventId());
        // 正常阻断事件保持 status 默认 0（AuthEventStatus::NORMAL），仅降级路径 NotifyDegradedClient 打标
        AuthEvent event(eventInfo.GetEventId(), eventInfo.GetContent());
        int64_t seqnum = result.seqnums[i];
        const std::string &clientId = result.clientIds[i];
        event.SetSeqnum(seqnum);
        event.SetVersion(eventInfo.GetVersion());
        event.SetUserId(userId);
        event.SetDeviceId(deviceId);
        event.SetDate(date);
        auto proxy = iface_cast<IAuthEventCallback>(targets[i].first);
        if (proxy == nullptr) {
            pushFailed++;
            AuthEventStatistics::GetInstance().IncrementDispatchFail(eventInfo.GetEventId());
            SGLOGE("callback proxy is null, eventId=%{public}" PRId64 ", clientId=%{public}s, seqnum=%{public}" PRId64,
                eventInfo.GetEventId(), clientId.c_str(), seqnum);
            continue;
        }
        int32_t ret = proxy->OnAuthEvent(event, seqnum);
        if (ret != SUCCESS) {
            pushFailed++;
            AuthEventStatistics::GetInstance().IncrementDispatchFail(eventInfo.GetEventId());
            SGLOGE("OnAuthEvent failed, eventId=%{public}" PRId64 ", clientId=%{public}s, seqnum=%{public}" PRId64
                ", ret=%{public}d", eventInfo.GetEventId(), clientId.c_str(), seqnum, ret);
            continue;
        }
        SGLOGD("OnAuthEvent pushed, eventId=%{public}" PRId64 ", clientId=%{public}s, seqnum=%{public}" PRId64,
            eventInfo.GetEventId(), clientId.c_str(), seqnum);
    }
    SGLOGI("push events done, eventId=%{public}" PRId64 ", count=%{public}zu, failed=%{public}zu",
        eventInfo.GetEventId(), targets.size(), pushFailed);
}

// 事件路由: 逐个 Client 生成独有 seqnum 并推送 OnAuthEvent
void AuthCoordinator::DispatchEventToClients(const DispatchParams &params)
{
    auto &manager = AuthEventSubscribeManager::GetInstance();
    std::vector<std::pair<sptr<IRemoteObject>, AuthStrategy>> targets;
    std::set<std::string> degraderClientIds;
    for (const auto &status : params.eventInfo.GetClientStatus()) {
        if (status.IsDegraded()) {
            degraderClientIds.insert(status.GetClientId());
        }
    }
    std::vector<sptr<AuthEventSessionService>> sessions = manager.GetSubscribedSessions(params.eventInfo.GetEventId());
    SGLOGI("eventId=%{public}" PRId64 ", subscribed=%{public}zu",
        params.eventInfo.GetEventId(), sessions.size());
    size_t skipped = 0;
    size_t degraded = 0;
    for (const auto &session : sessions) {
        if (session == nullptr || !session->IsValid()) {
            skipped++;
            SGLOGW("skip null/invalid session, eventId=%{public}" PRId64
                ", clientId=%{public}s", params.eventInfo.GetEventId(),
                (session != nullptr ? session->GetClientId().c_str() : "null"));
            continue;
        }
        std::string clientId = session->GetClientId();
        if (degraderClientIds.count(clientId) > 0) {
            degraded++;
            NotifyDegradedClient(params.eventInfo, session);
            continue;
        }
        RegisterNormalClient(params, session, targets);
    }
    SGLOGI("dispatch done, eventId=%{public}" PRId64
        ", subscribed=%{public}zu, sentClientCount=%{public}zu, defaultDenyCount=%{public}zu"
        ", degraded=%{public}zu, skipped=%{public}zu",
        params.eventInfo.GetEventId(), sessions.size(),
        params.ctx.sentClientCount.load(), params.ctx.defaultDenyCount.load(), degraded, skipped);
    // P1-3 + 发布顺序: 分片路由键统一在全部 client 注册完成后写入。
    // 注册期间（计数递增/clientAppInfos 写入）ctx 对外不可见：seqnum 为 per-client 递增
    // 计数、可被已授权恶意 client 预测，若逐 client 发布，对方不等推送即可提前回填，
    // FindRoutingContext 命中后与注册循环并发访问 ctx（数据竞争/聚合提前完成）。统一
    // 发布后，注册完成前的提前回填只会查不到键（NOT_FOUND），窗口彻底关闭
    for (size_t i = 0; i < params.result.seqnums.size() && i < params.result.clientIds.size(); ++i) {
        std::string seqnumKey = MakeSeqnumKey(params.result.clientIds[i], params.result.seqnums[i]);
        size_t shardIdx = GetSeqnumShardIndex(seqnumKey);
        std::lock_guard<ffrt::mutex> lk(seqnumShards_[shardIdx].mutex);
        seqnumShards_[shardIdx].seqnumToCtx[seqnumKey] = params.ctxPtr;
    }
    PushEventsToClients(params.eventInfo, targets, params.result);
}

// 超时处置: 400ms 超时后按各 Client 的 defaultTimeoutStrategy 处理
// ALLOW 超时记 TIMEOUT（对齐 JS AuthStrategy 枚举语义）；DENY 超时记 DENY 并触发阻断
// P0-2: 全程持 ctxMutex，避免与 SetAuthResult 数据竞争
void AuthCoordinator::HandleTimeout(std::shared_ptr<RoutingContext> ctxPtr)
{
    if (ctxPtr == nullptr) {
        return;
    }
    auto &ctx = *ctxPtr;
    SGLOGW("eventId=%{public}" PRId64 " timeout, handling pending clients, totalClients=%{public}zu"
        ", alreadyReplied=%{public}zu", ctx.eventId, ctx.clientTimeoutStrategies.size(),
        ctx.clientResults.size());
    size_t timeoutHandled = 0;
    size_t alreadyReplied = 0;
    std::lock_guard<ffrt::mutex> cvLock(ctx.ctxMutex);
    for (auto &[clientId, strategy] : ctx.clientTimeoutStrategies) {
        if (ctx.clientResults.find(clientId) != ctx.clientResults.end()) {
            alreadyReplied++;
            SGLOGD("timeout handle skip already-replied client, eventId=%{public}" PRId64
                ", clientId=%{public}s", ctx.eventId, clientId.c_str());
            continue;
        }
        HandleTimeoutClient(ctx, clientId, strategy);
        NotifyTimeoutResult(ctx, clientId);
        timeoutHandled++;
    }
    if (!ctx.completed) {
        ctx.mergedAuthStrategy = AuthStrategy::ALLOW;
        ctx.completed = true;
        SGLOGI("all timeout clients ALLOW, mergedAuthStrategy=ALLOW, eventId=%{public}" PRId64, ctx.eventId);
    }
    SGLOGW("eventId=%{public}" PRId64 " timeout handled, timeoutClients=%{public}zu"
        ", alreadyReplied=%{public}zu, mergedStrategy=%{public}d",
        ctx.eventId, timeoutHandled, alreadyReplied, static_cast<int32_t>(ctx.mergedAuthStrategy));
    SatisfyResultPromise(ctx);
}

// 单个 client 超时处置: 按 defaultTimeoutStrategy 记录结果 + 唤醒 clientPromise
// 调用方（HandleTimeout）已持 ctxMutex，本函数不重复加锁
void AuthCoordinator::HandleTimeoutClient(RoutingContext &ctx, const std::string &clientId, AuthStrategy strategy)
{
    int64_t seqnum = 0;
    auto appIt = ctx.clientAppInfos.find(clientId);
    if (appIt != ctx.clientAppInfos.end()) {
        seqnum = appIt->second.seqnum;
    }
    // 超时场景：无论默认策略是 ALLOW 还是 DENY，clientResults 统一记 TIMEOUT（表示该 client 超时未回填）
    // mergedAuthStrategy 才记录聚合策略（DENY 触发阻断）
    ctx.clientResults[clientId] = AuthStrategy::TIMEOUT;
    if (strategy == AuthStrategy::DENY) {
        // 超时且默认 DENY → mergedAuthStrategy 记 DENY，触发阻断
        ctx.mergedAuthStrategy = AuthStrategy::DENY;
        ctx.completed = true;
        SGLOGW("timeout DENY triggers block, eventId=%{public}" PRId64 ", clientId=%{public}s, seqnum=%{public}" PRId64,
            ctx.eventId, clientId.c_str(), seqnum);
    } else {
        // 超时且默认 ALLOW → 仅记 TIMEOUT，不影响聚合策略
        SGLOGW("timeout ALLOW client, record TIMEOUT, eventId=%{public}" PRId64 ", clientId=%{public}s"
            ", seqnum=%{public}" PRId64, ctx.eventId, clientId.c_str(), seqnum);
    }
}

// 超时 HA 打点: 所有超时订阅者都需上报 TIMEOUT 结果
// 调用方（HandleTimeout）已持 ctxMutex，本函数不重复加锁
void AuthCoordinator::NotifyTimeoutResult(RoutingContext &ctx, const std::string &clientId)
{
    auto appIt = ctx.clientAppInfos.find(clientId);
    if (appIt == ctx.clientAppInfos.end()) {
        SGLOGW("notify timeout result skip, appInfo not found, eventId=%{public}" PRId64 ", clientId=%{public}s",
            ctx.eventId, clientId.c_str());
        return;
    }
    cJSON *root = cJSON_CreateObject();
    cJSON_AddStringToObject(root, "content", ctx.eventContent.c_str());
    cJSON_AddStringToObject(root, "authResult", "TIMEOUT");
    char *jsonStr = cJSON_PrintUnformatted(root);
    if (jsonStr != nullptr) {
        AuthEventReporter::ReportAuthBlockResult(ctx.eventId, appIt->second.uid,
            ctx.beginTime, appIt->second.seqnum, std::string(jsonStr));
        cJSON_free(jsonStr);
    }
    cJSON_Delete(root);
}

// 聚合结果通知: resultPromise 唤醒 WaitForCompletion 的 future.wait_for
// 调用方已持 ctxMutex，本函数不重复加锁
void AuthCoordinator::SatisfyResultPromise(RoutingContext &ctx)
{
    if (ctx.resultPromise == nullptr) {
        SGLOGE("resultPromise is null, eventId=%{public}" PRId64, ctx.eventId);
        return;
    }
    if (ctx.resultPromiseSatisfied) {
        SGLOGD("resultPromise already satisfied, skip, eventId=%{public}" PRId64, ctx.eventId);
        return;
    }
    ctx.resultPromiseSatisfied = true;
    AuthResult result;
    result.SetMergedAuthStrategy(ctx.mergedAuthStrategy);
    ctx.resultPromise->set_value(result);
}

// P0-1: promise/future 等待 — ctxPtr 持有 shared_ptr 保证 ctx 存活，wait_for 不持锁
// 超时后 HandleTimeout 持 ctxMutex 修改 ctx 字段，erase 在 mutex_/分片锁内执行
void AuthCoordinator::WaitForCompletion(std::shared_ptr<RoutingContext> ctxPtr, AuthResult &result,
    const std::vector<int64_t> &seqnums, const std::vector<std::string> &clientIds)
{
    if (ctxPtr == nullptr || ctxPtr->resultPromise == nullptr) {
        SGLOGE("ctxPtr or resultPromise is null");
        return;
    }
    SGLOGI("wait for completion, eventId=%{public}" PRId64
        ", pendingCount=%{public}zu", ctxPtr->eventId, seqnums.size());
    auto future = ctxPtr->resultPromise->get_future();
    auto waitStart = std::chrono::steady_clock::now();
    auto status = future.wait_for(std::chrono::milliseconds(AUTH_RESULT_TIMEOUT_MS));
    auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - waitStart).count();
    if (status == ffrt::future_status::timeout) {
        SGLOGW("eventId=%{public}" PRId64 " timeout, elapsed=%{public}lldms, handling",
            ctxPtr->eventId, static_cast<long long>(elapsedMs));
        HandleTimeout(ctxPtr);
    } else {
        SGLOGI("eventId=%{public}" PRId64 " completed, mergedStrategy=%{public}d, elapsed=%{public}lldms",
            ctxPtr->eventId, static_cast<int32_t>(ctxPtr->mergedAuthStrategy),
            static_cast<long long>(elapsedMs));
    }
    BuildAuthResult(*ctxPtr, result);
    // 清理: seqnumShards_ 用分片锁，逐分片 erase 路由索引
    for (size_t i = 0; i < seqnums.size() && i < clientIds.size(); ++i) {
        std::string seqnumKey = MakeSeqnumKey(clientIds[i], seqnums[i]);
        size_t shardIdx = GetSeqnumShardIndex(seqnumKey);
        std::lock_guard<ffrt::mutex> lk(seqnumShards_[shardIdx].mutex);
        seqnumShards_[shardIdx].seqnumToCtx.erase(seqnumKey);
    }
    SGLOGD("routing context cleaned");
}

// RAII 守卫: 作用域退出时自动递减 per-provider 并发计数，保证任何退出路径（return/异常/ffrt 取消）都不泄漏配额
struct ActiveRequestGuard {
    sptr<AuthProviderSessionService> provider;
    explicit ActiveRequestGuard(sptr<AuthProviderSessionService> p) : provider(std::move(p)) {}
    ~ActiveRequestGuard()
    {
        if (provider != nullptr) {
            provider->DecrementActiveRequest();
        }
    }
    DISALLOW_COPY_AND_MOVE(ActiveRequestGuard);
};

// M11: ffrt 异步任务执行 dispatch + register + wait + notify + cleanup
// IPC 立即返回受理码，dispatch 在 ffrt 任务中执行，避免阻塞 SA IPC 线程
// P0-3: 捕获 sptr<AuthProviderSessionService> 而非裸指针，保证 provider 在 ffrt 任务执行期间存活
// P0-1: ctx 用 shared_ptr 管理，SetAuthResult 持拷贝延长生命周期，避免 erase 后 UAF
void AuthCoordinator::ProcessAuthResultAsync(sptr<AuthProviderSessionService> provider,
    const AuthEventInfo &event, const sptr<IRemoteObject> &resultCallback)
{
    AuthEventStatistics::GetInstance().IncrementRecvRequest(event.GetEventId());
    SGLOGI("submit ffrt task, eventId=%{public}" PRId64, event.GetEventId());
    ffrt::submit([this, provider, event, resultCallback]() {
        SGLOGI("ffrt task start");
        // RAII 守卫: 作用域退出时自动 DecrementActiveRequest，保证任何退出路径都不泄漏并发配额
        ActiveRequestGuard guard(provider);
        // provider 是 sptr，生命周期由 ffrt 任务保证；IsValid 检查 provider 是否被主动销毁
        if (provider == nullptr || !provider->IsValid()) {
            SGLOGE("provider invalid in ffrt task");
            AuthResult fallback;
            fallback.SetMergedAuthStrategy(AuthStrategy::ALLOW);
            NotifyAuthResult(resultCallback, fallback, event.GetEventId());
            return;  // guard 析构自动 DecrementActiveRequest（provider 为 null 时 guard 内部判空跳过）
        }
        // 直接用 ctxPtr 作为 dispatch 的工作 ctx，避免 local ctx 与 ctxPtr 之间的字段搬运
        // RegisterNormalClient 写入 ctxPtr 字段（via params.ctx = *ctxPtr），分片索引由
        // DispatchEventToClients 在注册循环完成后统一发布（via params.ctxPtr）
        auto ctxPtr = std::make_shared<RoutingContext>();
        ctxPtr->eventId = event.GetEventId();
        ctxPtr->beginTime = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        ctxPtr->eventContent = event.GetContent();
        ctxPtr->resultPromise = std::make_shared<ffrt::promise<AuthResult>>();
        SGLOGD("routing context created, contentLen=%{public}zu", ctxPtr->eventContent.size());
        DispatchResult dispatchResult;
        DispatchParams params{event, *ctxPtr, dispatchResult, ctxPtr};
        DispatchEventToClients(params);

        // 用 seqnums 判"无订阅"而非 sentClientCount：分片键已发布，恶意 client 提前回填可
        // 并发递减计数，误判会跳过 WaitForCompletion 的分片清理（路由键泄漏）
        if (dispatchResult.seqnums.empty()) {
            SGLOGI("no subscribed client, default ALLOW, eventId=%{public}" PRId64,
                event.GetEventId());
            ctxPtr->mergedAuthStrategy = AuthStrategy::ALLOW;
            AuthResult result;
            BuildAuthResult(*ctxPtr, result);
            NotifyAuthResult(resultCallback, result, event.GetEventId());
            return;  // guard 析构自动 DecrementActiveRequest
        }
        // Client 收到 OnAuthEvent 后调用 SetAuthResult，seqnumShards_ 已在 DispatchEventToClients
        // 注册循环结束后统一写入，注册期间提前回填查不到键（NOT_FOUND）
        SGLOGI("routing context registered, sentClientCount=%{public}zu",
            ctxPtr->sentClientCount.load());
        // wait + timeout + notify + cleanup（ctxPtr 持有 shared_ptr 保证 ctx 存活）
        AuthResult result;
        WaitForCompletion(ctxPtr, result, dispatchResult.seqnums, dispatchResult.clientIds);
        NotifyAuthResult(resultCallback, result, event.GetEventId());
        SGLOGI("async done, mergedStrategy=%{public}d",
            static_cast<int32_t>(result.GetMergedAuthStrategy()));
        // guard 析构自动 DecrementActiveRequest
    });
}

// IPC 异步应答: 返回码承载校验结果（是否接受请求）
// M11: IPC 立即返回受理码，dispatch + wait + callback 全部在 ffrt 异步任务中执行
// P0-3: 从 providerSessions_ 查找 sptr 传给 ffrt 任务，保证 provider 在任务执行期间存活
int32_t AuthCoordinator::RequestAuthResult(AuthProviderSessionService *provider,
    const AuthEventInfo &event, const sptr<IRemoteObject> &resultCallback)
{
    if (provider == nullptr || !provider->IsValid()) {
        SGLOGE("provider is null or invalid");
        AuthEventStatistics::GetInstance().IncrementRecvRequestReject(event.GetEventId());
        return BAD_PARAM;
    }
    // per-provider 并发上限校验 + 计数原子化（M6: 每 Provider 上限 128）
    // CAS 消除 TOCTOU：避免多线程同时通过 check 后递增超限
    if (!provider->TryIncrementActiveRequest(MAX_AUTH_REQUEST_CONCURRENT_PER_PROVIDER)) {
        SGLOGE("per-provider request exceed limit, count=%{public}zu", provider->GetActiveRequestCount());
        AuthEventStatistics::GetInstance().IncrementRecvRequestReject(event.GetEventId());
        return AUTH_REQUEST_EXCEED_LIMIT;
    }
    // P0-3: 查找 sptr 传给 ffrt 任务，避免裸指针在 provider 销毁后 UAF
    sptr<AuthProviderSessionService> providerSptr;
    {
        std::lock_guard<ffrt::mutex> lock(mutex_);
        auto iter = FindProviderLocked(provider);
        if (iter == providerSessions_.end()) {
            SGLOGE("provider not found in sessions");
            provider->DecrementActiveRequest();  // 回滚已递增的计数
            AuthEventStatistics::GetInstance().IncrementRecvRequestReject(event.GetEventId());
            return BAD_PARAM;
        }
        providerSptr = *iter;
    }
    // 事件归属校验（fail-closed）：provider 仅可对配置中声明归属本 serviceId 的事件发起授权请求，
    // 防止跨服务事件伪造（service A 的 provider 以 B 的事件发起授权，污染 B 的事件路由与统计）。
    // 三类拒绝：事件未配置 / 配置未声明归属 serviceId / 归属与 provider 注册的 serviceId 不符。
    EventCfg eventCfg {};
    if (!ConfigDataManager::GetInstance().GetEventConfig(event.GetEventId(), eventCfg) ||
        eventCfg.serviceId.empty() || eventCfg.serviceId != provider->GetServiceId()) {
        SGLOGE("event ownership check failed, eventId=%{public}" PRId64
            ", cfgServiceId=%{public}s, providerServiceId=%{public}s", event.GetEventId(),
            eventCfg.serviceId.c_str(), provider->GetServiceId().c_str());
        provider->DecrementActiveRequest();  // 回滚已递增的并发计数（与 not-found 路径同款）
        AuthEventStatistics::GetInstance().IncrementRecvRequestReject(event.GetEventId());
        return BAD_PARAM;
    }
    int64_t eventId = event.GetEventId();
    SGLOGI("RequestAuthResult, eventId=%{public}" PRId64
        ", activeRequestCount=%{public}zu", eventId, provider->GetActiveRequestCount());
    // ffrt 异步任务：dispatch + register + wait + notify + cleanup
    ProcessAuthResultAsync(providerSptr, event, resultCallback);
    SGLOGI("request accepted, eventId=%{public}" PRId64, eventId);
    return SUCCESS;
}

// 双计数递减: sentClientCount-- + 若 DENY 策略则 defaultDenyCount--
// 调用方（RecordClientResult，经 SetAuthResult）持 ctxMutex：check-then-decrement 在锁内
// 串行安全；计数 atomic 化的原因见 RoutingContext 内注释（ffrt 侧存在锁外读取）
void AuthCoordinator::DecrementCounters(RoutingContext &ctx, const std::string &clientId)
{
    if (ctx.sentClientCount > 0) {
        ctx.sentClientCount--;
    }
    auto it = ctx.clientTimeoutStrategies.find(clientId);
    if (it != ctx.clientTimeoutStrategies.end() && it->second == AuthStrategy::DENY) {
        if (ctx.defaultDenyCount > 0) {
            ctx.defaultDenyCount--;
        }
    }
    SGLOGD("decrement counters, eventId=%{public}" PRId64 ", clientId=%{public}s"
        ", sentClientCount=%{public}zu, defaultDenyCount=%{public}zu",
        ctx.eventId, clientId.c_str(), ctx.sentClientCount.load(), ctx.defaultDenyCount.load());
}

// 从严策略判定: 任一 DENY → 立即阻断；全部 ALLOW → 放行
void AuthCoordinator::EvaluateStrictPolicy(RoutingContext &ctx, AuthStrategy authStrategy,
    int64_t eventId, const std::string &clientId)
{
    if (authStrategy == AuthStrategy::DENY) {
        ctx.mergedAuthStrategy = AuthStrategy::DENY;
        ctx.completed = true;
        if (ctx.resultPromise != nullptr && !ctx.resultPromiseSatisfied) {
            ctx.resultPromiseSatisfied = true;
            AuthResult result;
            result.SetMergedAuthStrategy(AuthStrategy::DENY);
            ctx.resultPromise->set_value(result);
        }
        SGLOGI("strict policy: DENY, eventId=%{public}" PRId64 ", clientId=%{public}s", eventId, clientId.c_str());
    } else if (ctx.sentClientCount == 0 && ctx.defaultDenyCount == 0) {
        ctx.mergedAuthStrategy = AuthStrategy::ALLOW;
        ctx.completed = true;
        if (ctx.resultPromise != nullptr && !ctx.resultPromiseSatisfied) {
            ctx.resultPromiseSatisfied = true;
            AuthResult result;
            result.SetMergedAuthStrategy(AuthStrategy::ALLOW);
            ctx.resultPromise->set_value(result);
        }
        SGLOGI("strict policy: all ALLOW, eventId=%{public}" PRId64 ", clientId=%{public}s",
            eventId, clientId.c_str());
    }
}

// P0-1 + P1-3: Client 回填 — 分片锁内查找 + 拷贝 shared_ptr（~2μs），释放分片锁后用 ctxMutex 修改字段
// shared_ptr 保证 ctx 存活，即使 WaitForCompletion 已清理 seqnumShards_，ctx 仍存活到 SetAuthResult 结束
// 拆分为 FindRoutingContext + RecordClientResult + ReportDenyResult，避免单函数超过 50 行
std::shared_ptr<AuthCoordinator::RoutingContext> AuthCoordinator::FindRoutingContext(
    const std::string &clientId, int64_t seqnum)
{
    std::string seqnumKey = MakeSeqnumKey(clientId, seqnum);
    // P1-3: 只锁对应分片（~2μs），不锁全局 mutex_，不同 request 的 SetAuthResult 可并发
    size_t shardIdx = GetSeqnumShardIndex(seqnumKey);
    std::shared_ptr<RoutingContext> ctxPtr;  // 函数体内，已进入类作用域，无需限定
    {
        std::lock_guard<ffrt::mutex> shardLock(seqnumShards_[shardIdx].mutex);
        auto it = seqnumShards_[shardIdx].seqnumToCtx.find(seqnumKey);
        if (it == seqnumShards_[shardIdx].seqnumToCtx.end()) {
            // 从严策略下，首个DENY会立即触发 清理所有的 seqnumKey(包括未响应的client)
            // 迟到的client回填会查不到key -- 这是正常竞态，返回nullptr让上层跳过ha打点
            SGLOGW("seqnumKey already cleaned, clientId=%{public}s, seqnum=%{public}" PRId64, clientId.c_str(), seqnum);
            return nullptr;
        }
        ctxPtr = it->second;  // 拷贝 shared_ptr，引用计数+1，ctx 生命周期延长到 SetAuthResult 结束
    }  // 释放分片锁，其他 SetAuthResult 可并发查找
    SGLOGD("seqnumKey hit, clientId=%{public}s, seqnum=%{public}" PRId64 ", shardIdx=%{public}zu",
        clientId.c_str(), seqnum, shardIdx);
    return ctxPtr;
}

// 回填单个 client 策略: 记录 + promise set_value + DecrementCounters + EvaluateStrictPolicy
// 调用方（SetAuthResult）已持 ctxMutex，本函数不重复加锁
void AuthCoordinator::RecordClientResult(RoutingContext &ctx, const std::string &clientId, AuthStrategy strategy)
{
    if (ctx.completed) {
        SGLOGW("ctx already completed, skip late result, eventId=%{public}" PRId64 ", clientId=%{public}s"
            ", strategy=%{public}d", ctx.eventId, clientId.c_str(), static_cast<int32_t>(strategy));
        return;
    }
    // 幂等防护: 同一 client 重复回填（含恶意 client 在 400ms 窗口内重复使用同一 seqnum）
    // 只记一次，防止 DecrementCounters 多减导致"全部完成"误判提前、漏掉其他 client 的意见
    if (ctx.clientResults.find(clientId) != ctx.clientResults.end()) {
        SGLOGW("duplicate client reply, skip, eventId=%{public}" PRId64 ", clientId=%{public}s"
            ", strategy=%{public}d", ctx.eventId, clientId.c_str(), static_cast<int32_t>(strategy));
        return;
    }
    AuthEventStatistics::GetInstance().IncrementReply(ctx.eventId);
    ctx.clientResults[clientId] = strategy;
    DecrementCounters(ctx, clientId);
    EvaluateStrictPolicy(ctx, strategy, ctx.eventId, clientId);
    // ALLOW 回填但还有 pending client：聚合未完成，记录中间态便于排查"哪个 client 还没回填"
    if (strategy == AuthStrategy::ALLOW && !ctx.completed) {
        SGLOGI("allow received but still pending, eventId=%{public}" PRId64 ", clientId=%{public}s"
            ", sentClientCount=%{public}zu, defaultDenyCount=%{public}zu",
            ctx.eventId, clientId.c_str(), ctx.sentClientCount.load(), ctx.defaultDenyCount.load());
    }
}

// 阻断回填 HA 打点: 仅 DENY 时上报，迟到响应已提前返回不会到达此处
// 调用方（SetAuthResult）已持 ctxMutex，本函数不重复加锁
void AuthCoordinator::ReportDenyResult(const RoutingContext &ctx, const std::string &clientId)
{
    auto appIt = ctx.clientAppInfos.find(clientId);
    if (appIt == ctx.clientAppInfos.end()) {
        SGLOGW("report deny result skip, appInfo not found, eventId=%{public}" PRId64 ", clientId=%{public}s",
            ctx.eventId, clientId.c_str());
        return;
    }
    cJSON *root = cJSON_CreateObject();
    cJSON_AddStringToObject(root, "content", ctx.eventContent.c_str());
    cJSON_AddStringToObject(root, "authResult", "DENY");
    char *jsonStr = cJSON_PrintUnformatted(root);
    if (jsonStr != nullptr) {
        AuthEventReporter::ReportAuthBlockResult(ctx.eventId, appIt->second.uid,
            ctx.beginTime, appIt->second.seqnum, std::string(jsonStr));
        cJSON_free(jsonStr);
    }
    cJSON_Delete(root);
}

int32_t AuthCoordinator::SetAuthResult(AuthEventSessionService *session, const AuthEvent &event,
    int32_t authStrategy)
{
    if (session == nullptr) {
        return BAD_PARAM;
    }
    AuthStrategy strategy = static_cast<AuthStrategy>(authStrategy);
    int64_t seqnum = event.GetSeqnum();
    std::string clientId = session->GetClientId();
    int64_t eventId = event.GetEventId();
    SGLOGI("SetAuthResult, eventId=%{public}" PRId64 ", clientId=%{public}s, seqnum=%{public}" PRId64
        ", authStrategy=%{public}d", eventId, clientId.c_str(), seqnum, authStrategy);
    auto ctxPtr = FindRoutingContext(clientId, seqnum);
    if (ctxPtr == nullptr) {
        SGLOGW("SetAuthResult ctx not found, eventId=%{public}" PRId64 ", clientId=%{public}s, seqnum=%{public}" PRId64
            " (already completed by strict DENY or timeout)", eventId, clientId.c_str(), seqnum);
        return NOT_FOUND;
    }
    // 回填绑定校验：回填必须命中其分发实例——eventId 与路由上下文一致（seqnum 已定位实例）。
    // 错配说明回填畸形/伪造，fail-closed 拒绝
    if (ctxPtr->eventId != eventId) {
        SGLOGW("reply eventId mismatch, reject, replyEventId=%{public}" PRId64
            ", ctxEventId=%{public}" PRId64 ", clientId=%{public}s, seqnum=%{public}" PRId64,
            eventId, ctxPtr->eventId, clientId.c_str(), seqnum);
        return BAD_PARAM;
    }
    // P0-1: 用 ctx 自己的 ctxMutex 保护字段修改（per-request，不同 request 之间无竞争）
    std::lock_guard<ffrt::mutex> cvLock(ctxPtr->ctxMutex);
    RecordClientResult(*ctxPtr, clientId, strategy);
    if (strategy == AuthStrategy::DENY) {
        ReportDenyResult(*ctxPtr, clientId);
    }
    SGLOGI("SetAuthResult done, eventId=%{public}" PRId64 ", clientId=%{public}s, seqnum=%{public}" PRId64
        ", strategy=%{public}d, sentClientCount=%{public}zu, defaultDenyCount=%{public}zu",
        eventId, clientId.c_str(), seqnum, authStrategy, ctxPtr->sentClientCount.load(),
        ctxPtr->defaultDenyCount.load());
    return SUCCESS;
}

// 构建 AuthResult
void AuthCoordinator::BuildAuthResult(RoutingContext &ctx, AuthResult &result)
{
    result.SetMergedAuthStrategy(ctx.mergedAuthStrategy);
    std::vector<ClientAuthResult> clientResults;
    for (const auto &[clientId, strategy] : ctx.clientResults) {
        clientResults.emplace_back(clientId, strategy);
    }
    result.SetClientAuthResult(clientResults);
    // 聚合完成时打印每个 client 的最终策略，便于定位"哪个 client 阻断/超时/放行"
    std::string resultDetail;
    for (size_t i = 0; i < clientResults.size(); ++i) {
        if (i > 0) {
            resultDetail += ",";
        }
        resultDetail += clientResults[i].GetClientId() + "="
            + std::to_string(static_cast<int32_t>(clientResults[i].GetAuthStrategy()));
    }
    SGLOGI("build auth result, eventId=%{public}" PRId64 ", mergedStrategy=%{public}d, clientCount=%{public}zu"
        ", detail=[%{public}s]", ctx.eventId, static_cast<int32_t>(ctx.mergedAuthStrategy),
        clientResults.size(), resultDetail.c_str());
}

// SA 聚合完成后回调通知 kit → kit 收到 AuthResult → 触发 Promise 或 std::function
void AuthCoordinator::NotifyAuthResult(const sptr<IRemoteObject> &callback, const AuthResult &result,
    int64_t eventId)
{
    if (callback == nullptr) {
        SGLOGE("result callback is null");
        return;
    }
    SGLOGI("notify auth result, eventId=%{public}" PRId64 ", mergedStrategy=%{public}d",
        eventId, static_cast<int32_t>(result.GetMergedAuthStrategy()));
    auto proxy = iface_cast<IAuthResultCallback>(callback);
    if (proxy == nullptr) {
        SGLOGE("auth result callback proxy is null");
        return;
    }
    proxy->OnAuthResult(result);
    AuthEventStatistics::GetInstance().IncrementNotifyResult(eventId);
    SGLOGI("OnAuthResult sent, eventId=%{public}" PRId64 ", mergedStrategy=%{public}d, clientCount=%{public}zu",
        eventId, static_cast<int32_t>(result.GetMergedAuthStrategy()), result.GetClientAuthResult().size());
}

std::vector<AuthClientInfo> AuthCoordinator::CollectClientInfos(const std::string &serviceId)
{
    // eventIds_/eventServiceMap_ 是会话可变状态，只能持管理器锁读取；过滤与组装已
    // 下沉到管理器锁内完成（GetSubscribedSessions 同款"锁内快照、锁外消费"模式），
    // 本层只消费值快照，修复锁外遍历会话共享集合的数据竞争。
    auto infos = AuthEventSubscribeManager::GetInstance().CollectClientInfos(serviceId);
    SGLOGD("collect client infos, serviceId=%{public}s, count=%{public}zu", serviceId.c_str(), infos.size());
    return infos;
}

// 验收: Client 状态通知 — 只回调 serviceId 匹配的 provider，上报订阅该 serviceId 的全量 client 列表。
// 调用方传入变更的 serviceId，本函数只通知 serviceId 相同的 provider，其他 provider 不受影响。
void AuthCoordinator::NotifyClientStatusChanged(const std::string &serviceId)
{
    // 锁内收集 serviceId 匹配的有效 provider callback（锁外发 IPC 避免嵌套持锁调 IPC）
    std::vector<sptr<IRemoteObject>> callbacks;
    {
        std::lock_guard<ffrt::mutex> lock(mutex_);
        for (const auto &provider : providerSessions_) {
            if (provider != nullptr && provider->IsValid() && provider->GetServiceId() == serviceId) {
                callbacks.push_back(provider->GetCallback());
            }
        }
    }
    if (callbacks.empty()) {
        SGLOGD("no matching provider, serviceId=%{public}s", serviceId.c_str());
        return;
    }
    // 全量收集订阅了该 serviceId 的 client 信息（非增量）
    auto clientInfos = CollectClientInfos(serviceId);
    SGLOGI("notify client status changed, serviceId=%{public}s, clientCount=%{public}zu, providerCount=%{public}zu",
        serviceId.c_str(), clientInfos.size(), callbacks.size());
    for (const auto &cb : callbacks) {
        auto proxy = iface_cast<IAuthProviderCallback>(cb);
        if (proxy != nullptr) {
            proxy->OnClientStatusChanged(clientInfos);
        } else {
            SGLOGE("auth provider callback proxy is null, serviceId=%{public}s", serviceId.c_str());
        }
    }
    SGLOGD("notify clients status changed done, serviceId=%{public}s, providerCount=%{public}zu",
        serviceId.c_str(), callbacks.size());
}

AuthProviderSessionDeathRecipient::AuthProviderSessionDeathRecipient(wptr<AuthProviderSessionService> provider)
    : provider_(std::move(provider))
{
}

void AuthProviderSessionDeathRecipient::OnRemoteDied(const wptr<IRemoteObject> &remote)
{
    SGLOGI("auth provider died, clean session");
    // wptr.promote() 临时提升为强引用，若 Provider 已析构则返回 nullptr，安全跳过
    auto provider = provider_.promote();
    if (provider == nullptr) {
        return;
    }
    AuthCoordinator::GetInstance().RemoveProvider(provider);
}
} // namespace OHOS::Security::SecurityGuard

#endif // SECURITY_GUARD_AUTH_EVENT_ENABLE

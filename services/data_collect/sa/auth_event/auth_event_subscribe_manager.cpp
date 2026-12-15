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

#include "auth_event_subscribe_manager.h"

#include <algorithm>
#include <cinttypes>

#include "accesstoken_kit.h"
#include "ipc_skeleton.h"

#include "auth_event_callback_proxy.h"
#include "auth_coordinator.h"
#include "auth_event_device_info.h"
#include "i_auth_event_callback.h"
#include "security_guard_define.h"
#include "security_guard_log.h"

#ifdef SECURITY_GUARD_AUTH_EVENT_ENABLE
namespace OHOS::Security::SecurityGuard {

AuthEventSubscribeManager& AuthEventSubscribeManager::GetInstance()
{
    static AuthEventSubscribeManager instance;
    return instance;
}

AuthEventSubscribeManager::AuthEventSubscribeManager()
{
    // 允许接入的 native token uid 白名单：具体值待产品确认后补入；
    // 空清单表示暂拒所有 native token 接入，补值后即生效。
    allowedUids_ = {1250};
}

AuthEventSubscribeManager::~AuthEventSubscribeManager() = default;

bool AuthEventSubscribeManager::IsUidAllowed(int32_t uid) const
{
    return std::find(allowedUids_.begin(), allowedUids_.end(), uid) != allowedUids_.end();
}

int32_t AuthEventSubscribeManager::IsCallerAllowed()
{
    AccessToken::AccessTokenID callerToken = IPCSkeleton::GetCallingTokenID();
    AccessToken::ATokenTypeEnum tokenType = AccessToken::AccessTokenKit::GetTokenTypeFlag(callerToken);
    if (tokenType == AccessToken::ATokenTypeEnum::TOKEN_NATIVE) {
        int32_t callingUid = static_cast<int32_t>(IPCSkeleton::GetCallingAppUid());
        if (!GetInstance().IsUidAllowed(callingUid)) {
            SGLOGE("native caller uid not allowed");
            return NO_PERMISSION;
        }
        return SUCCESS;
    }
    if (tokenType == AccessToken::ATokenTypeEnum::TOKEN_HAP) {
        int code = AccessToken::AccessTokenKit::VerifyAccessToken(callerToken, AUTH_AUDIT_EVENT_PERMISSION);
        if (code == AccessToken::PermissionState::PERMISSION_GRANTED) {
            return SUCCESS;
        }
        SGLOGE("hap caller verify access token denied");
        return NO_PERMISSION;
    }
    SGLOGE("token type not allowed");
    return NO_PERMISSION;
}

int32_t AuthEventSubscribeManager::CheckQuotaLocked(pid_t callerPid) const
{
    if (sessions_.size() >= MAX_AUTH_EVENT_CLIENT_SIZE) {
        SGLOGE("max client size limited");
        return CLIENT_EXCEED_GLOBAL_LIMIT;
    }
    size_t pidClientCount = 0;
    for (const auto &session : sessions_) {
        if (session != nullptr && session->GetPid() == callerPid) {
            ++pidClientCount;
        }
    }
    if (pidClientCount >= MAX_AUTH_EVENT_CLIENT_SIZE_ONE_PROCESS) {
        SGLOGE("max client size one process limited");
        return CLIENT_EXCEED_PROCESS_LIMIT;
    }
    return SUCCESS;
}

std::set<sptr<AuthEventSessionService>>::iterator AuthEventSubscribeManager::FindSessionLocked(
    AuthEventSessionService *session)
{
    return std::find_if(sessions_.begin(), sessions_.end(),
        [session](const sptr<AuthEventSessionService> &item) { return item.GetRefPtr() == session; });
}

void AuthEventSubscribeManager::RemoveSessionLocked(const sptr<AuthEventSessionService> &session)
{
    auto iter = sessions_.find(session);
    if (iter != sessions_.end()) {
        (*iter)->MarkInvalid();
        sessions_.erase(iter);
    }
}

int32_t AuthEventSubscribeManager::CreateAuthEventClient(const CreateClientParams &params,
    sptr<IRemoteObject> &sessionRemote)
{
    if (params.callback == nullptr) {
        SGLOGE("callback is null");
        return NULL_OBJECT;
    }
    sptr<AuthEventSessionService> session {};
    {
        std::lock_guard<ffrt::mutex> lock(mutex_);
        int32_t code = CheckQuotaLocked(params.callerPid);
        if (code != SUCCESS) {
            return code;
        }
        for (const auto &item : sessions_) {
            if (item != nullptr && item->GetCallback() == params.callback) {
                SGLOGE("callback already has session");
                return BAD_PARAM;
            }
        }
        AuthStrategy strategy = params.timeoutAllowFlag ? AuthStrategy::ALLOW : AuthStrategy::DENY;
        session = new (std::nothrow) AuthEventSessionService(params.callerPid, params.callerUid,
            strategy, params.defaultTimeoutMs, params.callback);
        if (session == nullptr) {
            SGLOGE("new session fail");
            return FAILED;
        }
        session->SetBundleName(params.bundleName);
        sessions_.insert(session);
    }
    // AddDeathRecipient 是跨进程调用，放锁外执行；失败则回滚会话，避免孤儿会话占用配额
    sptr<AuthEventSessionDeathRecipient> recipient = new (std::nothrow) AuthEventSessionDeathRecipient(session);
    if (recipient == nullptr || !params.callback->AddDeathRecipient(recipient)) {
        SGLOGE("add death recipient fail");
        std::lock_guard<ffrt::mutex> lock(mutex_);
        RemoveSessionLocked(session);
        return FAILED;
    }
    session->SetDeathRecipient(recipient);
    sessionRemote = session;
    // 订阅入口刷新 userId/deviceId 缓存，推送路径只读缓存不查询
    AuthEventDeviceInfo::GetInstance().Init();
    SGLOGI("create auth event client, pid=%{public}d", static_cast<int32_t>(params.callerPid));
    return SUCCESS;
}

int32_t AuthEventSubscribeManager::SubscribeAuthEvent(AuthEventSessionService *session, int64_t eventId,
    const std::string &serviceId)
{
    {
        std::lock_guard<ffrt::mutex> lock(mutex_);
        auto iter = FindSessionLocked(session);
        if (iter == sessions_.end()) {
            SGLOGE("session not found");
            return NOT_FOUND;
        }
        auto &eventIds = (*iter)->GetEventIds();
        if (eventIds.size() >= MAX_AUTH_EVENT_SUBSCRIBE_SIZE) {
            SGLOGE("subscribe size limited");
            return BAD_PARAM;
        }
        eventIds.insert(eventId);
        (*iter)->RegisterEventService(eventId, serviceId);
    }
    // 订阅入口刷新 userId/deviceId 缓存，推送路径只读缓存不查询
    AuthEventDeviceInfo::GetInstance().Init();
    // 异步通知该 serviceId 对应的 provider，上报订阅该 serviceId 的全量 client 列表
    ffrt::submit([serviceId]() { AuthCoordinator::GetInstance().NotifyClientStatusChanged(serviceId); });
    SGLOGI("subscribe auth event, eventId=%{public}" PRId64 ", serviceId=%{public}s", eventId, serviceId.c_str());
    return SUCCESS;
}

int32_t AuthEventSubscribeManager::UnsubscribeAuthEvent(AuthEventSessionService *session, int64_t eventId)
{
    std::string serviceId;
    {
        std::lock_guard<ffrt::mutex> lock(mutex_);
        auto iter = FindSessionLocked(session);
        if (iter == sessions_.end()) {
            SGLOGE("session not found");
            return BAD_PARAM;
        }
        // erase 前保存 serviceId，用于通知对应的 provider
        serviceId = (*iter)->GetServiceIdForEvent(eventId);
        (*iter)->GetEventIds().erase(eventId);
        (*iter)->UnregisterEventService(eventId);
    }
    // 异步通知该 serviceId 对应的 provider，上报订阅该 serviceId 的全量 client 列表
    if (!serviceId.empty()) {
        ffrt::submit([serviceId]() { AuthCoordinator::GetInstance().NotifyClientStatusChanged(serviceId); });
    }
    SGLOGI("unsubscribe auth event, eventId=%{public}" PRId64, eventId);
    return SUCCESS;
}

// 验收: Client 扩展参数 — defaultTimeoutStrategy 保存到会话，供协调者超时处置时读取
// IPC 异步应答: 返回码承载受理校验结果（长度/会话/容量），对外接口保持同步签名不变；
// 从严聚合 + promise 解阻塞 + DENY HA 打点为慢路径，转 ffrt 异步执行，避免阻塞 SA IPC 线程。
// 对齐 RequestAuthResult 的 P0-3 范式：锁内拷贝 sptr 传给 ffrt 任务，会话销毁后不 UAF
int32_t AuthEventSubscribeManager::SetAuthResult(AuthEventSessionService *session, const AuthEvent &event,
    int32_t authStrategy)
{
    AuthStrategy strategy = static_cast<AuthStrategy>(authStrategy);
    // content/metadata 上限与 provider 链路统一（security_guard_define.h）：provider content 经
    // PushEventsToClients 推送原样到达 client，回填守卫不得比 requestAuthResult 入口更严
    if (event.GetContent().size() > AUTH_EVENT_CONTENT_MAX_LEN ||
        event.GetMetadata().size() > AUTH_EVENT_CONTENT_MAX_LEN) {
        SGLOGE("content or metadata too long");
        return BAD_PARAM;
    }
    sptr<AuthEventSessionService> sessionSptr;
    {
        std::lock_guard<ffrt::mutex> lock(mutex_);
        auto iter = FindSessionLocked(session);
        if (iter == sessions_.end()) {
            SGLOGE("session not found");
            return BAD_PARAM;
        }
        if (authResults_.find(event.GetEventId()) == authResults_.end() &&
            authResults_.size() >= MAX_AUTH_EVENT_RESULT_SIZE) {
            SGLOGE("auth result size limited");
            return FILTER_EXCEED_LIMIT;
        }
        authResults_[event.GetEventId()] = strategy;
        // P0-3: 拷贝 sptr 传给 ffrt 任务，避免裸指针在会话销毁后 UAF
        sessionSptr = *iter;
    }
    // 锁外异步转发到 Coordinator：迟到回填由 FindRoutingContext(分片已清理)/ctx.completed
    // 既有竞态语义兜底，与超时路径行为一致（event 按值捕获，避免引用悬垂）
    ffrt::submit([sessionSptr, event, authStrategy]() {
        int32_t coordResult = AuthCoordinator::GetInstance().SetAuthResult(sessionSptr.GetRefPtr(), event,
            authStrategy);
        SGLOGI("async set auth result done, eventId=%{public}" PRId64 ", authStrategy=%{public}d"
            ", coordResult=%{public}d", event.GetEventId(), authStrategy, coordResult);
    });
    SGLOGI("set auth result accepted, eventId=%{public}" PRId64 ", authStrategy=%{public}d",
        event.GetEventId(), authStrategy);
    return SUCCESS;
}

int32_t AuthEventSubscribeManager::GetAuthResult(int64_t eventId, AuthStrategy &authStrategy)
{
    std::lock_guard<ffrt::mutex> lock(mutex_);
    auto iter = authResults_.find(eventId);
    if (iter == authResults_.end()) {
        return NOT_FOUND;
    }
    authStrategy = iter->second;
    return SUCCESS;
}

int32_t AuthEventSubscribeManager::DestroyAuthEventClient(AuthEventSessionService *session)
{
    if (session == nullptr) {
        return BAD_PARAM;
    }
    // 锁内收集该 client 订阅过的所有 serviceId（remove 后 eventServiceMap_ 随 session 析构，需提前保存）
    std::set<std::string> serviceIds;
    {
        std::lock_guard<ffrt::mutex> lock(mutex_);
        for (const auto &eventId : session->GetEventIds()) {
            serviceIds.insert(session->GetServiceIdForEvent(eventId));
        }
        RemoveSessionLocked(session);
    }
    // RemoveDeathRecipient 是跨进程调用，放锁外执行；重复 Destroy 幂等返回 SUCCESS
    sptr<IRemoteObject> callback = session->GetCallback();
    sptr<IRemoteObject::DeathRecipient> recipient = session->GetDeathRecipient();
    if (callback != nullptr && recipient != nullptr) {
        callback->RemoveDeathRecipient(recipient);
    }
    // 异步通知该 client 订阅过的每个 serviceId 对应的 provider，上报全量 client 列表
    for (const auto &sid : serviceIds) {
        if (!sid.empty()) {
            ffrt::submit([sid]() { AuthCoordinator::GetInstance().NotifyClientStatusChanged(sid); });
        }
    }
    SGLOGI("destroy auth event client, notifiedServiceCount=%{public}zu", serviceIds.size());
    return SUCCESS;
}

void AuthEventSubscribeManager::RemoveSession(const sptr<AuthEventSessionService> &session)
{
    if (session == nullptr) {
        return;
    }
    // 锁内收集该 client 订阅过的所有 serviceId（remove 后 eventServiceMap_ 随 session 析构，需提前保存）
    std::set<std::string> serviceIds;
    {
        std::lock_guard<ffrt::mutex> lock(mutex_);
        for (const auto &eventId : session->GetEventIds()) {
            serviceIds.insert(session->GetServiceIdForEvent(eventId));
        }
        RemoveSessionLocked(session);
    }
    // RemoveDeathRecipient 是跨进程调用，放锁外执行
    sptr<IRemoteObject> callback = session->GetCallback();
    sptr<IRemoteObject::DeathRecipient> recipient = session->GetDeathRecipient();
    if (callback != nullptr && recipient != nullptr) {
        callback->RemoveDeathRecipient(recipient);
    }
    // 异步通知该 client 订阅过的每个 serviceId 对应的 provider，上报全量 client 列表
    for (const auto &sid : serviceIds) {
        if (!sid.empty()) {
            ffrt::submit([sid]() { AuthCoordinator::GetInstance().NotifyClientStatusChanged(sid); });
        }
    }
}

void AuthEventSubscribeManager::NotifyAuthEvent(const AuthEvent &event)
{
    // 同 SetAuthResult：content/metadata 上限与 provider 链路统一（AUTH_EVENT_CONTENT_MAX_LEN）
    if (event.GetContent().size() > AUTH_EVENT_CONTENT_MAX_LEN ||
        event.GetMetadata().size() > AUTH_EVENT_CONTENT_MAX_LEN) {
        SGLOGE("content or metadata too long, discard event");
        return;
    }
    // 锁内快照命中会话的回调，锁外执行推送，避免持锁跨进程调用
    std::vector<sptr<IRemoteObject>> callbacks {};
    {
        std::lock_guard<ffrt::mutex> lock(mutex_);
        for (const auto &session : sessions_) {
            if (session == nullptr || session->GetCallback() == nullptr) {
                continue;
            }
            if (!session->IsEventSubscribed(event.GetEventId())) {
                continue;
            }
            callbacks.push_back(session->GetCallback());
        }
    }
    for (const auto &callback : callbacks) {
        auto proxy = iface_cast<IAuthEventCallback>(callback);
        if (proxy == nullptr) {
            SGLOGE("auth event callback proxy is null");
            continue;
        }
        proxy->OnAuthEvent(event, 0);
    }
}

// 供 AuthCoordinator 调用: 查询订阅了指定 eventId 的所有有效 Client 会话
std::vector<sptr<AuthEventSessionService>> AuthEventSubscribeManager::GetSubscribedSessions(int64_t eventId)
{
    std::vector<sptr<AuthEventSessionService>> result;
    std::lock_guard<ffrt::mutex> lock(mutex_);
    for (const auto &session : sessions_) {
        if (session == nullptr || !session->IsValid()) {
            continue;
        }
        if (session->IsEventSubscribed(eventId)) {
            result.push_back(session);
        }
    }
    return result;
}

// 供 AuthCoordinator 调用: 收集订阅了指定 serviceId 的全量 client 信息。
// eventIds_/eventServiceMap_ 是会话可变状态、仅本锁内可读，过滤与组装整体在锁内
// 完成后返回值快照，调用方锁外只消费快照（修复锁外遍历会话共享集合的数据竞争）。
std::vector<AuthClientInfo> AuthEventSubscribeManager::CollectClientInfos(const std::string &serviceId)
{
    std::vector<AuthClientInfo> infos;
    std::lock_guard<ffrt::mutex> lock(mutex_);
    for (const auto &session : sessions_) {
        if (session == nullptr || !session->IsValid()) {
            continue;
        }
        // 按 provider 的 serviceId 过滤：只收集订阅了属于该 serviceId 的 eventId 的 client。
        // 同一 client 若订阅了不同 serviceId 的 eventId，会在不同 provider 的列表里各出现一次，
        // 但 subscribedEvents 只含属于该 serviceId 的 eventId（按 serviceId 拆分）。
        std::vector<int64_t> matchedEvents;
        for (const auto &eventId : session->GetEventIds()) {
            if (session->GetServiceIdForEvent(eventId) == serviceId) {
                matchedEvents.push_back(eventId);
            }
        }
        if (matchedEvents.empty()) {
            continue;  // 该 client 未订阅属于此 serviceId 的 eventId，跳过
        }
        AuthClientInfo info;
        info.SetClientId(session->GetClientId());
        info.SetBundleName(session->GetBundleName());
        info.SetSubscribedEvents(matchedEvents);
        info.SetDefaultTimeoutStrategy(session->GetTimeoutStrategy());
        info.SetDefaultTimeoutMs(session->GetDefaultTimeoutMs());
        infos.push_back(info);
    }
    return infos;
}
} // namespace OHOS::Security::SecurityGuard

#endif // SECURITY_GUARD_AUTH_EVENT_ENABLE

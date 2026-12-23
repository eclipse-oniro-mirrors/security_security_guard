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

#ifndef SECURITY_GUARD_AUTH_PROVIDER_SESSION_SERVICE_H
#define SECURITY_GUARD_AUTH_PROVIDER_SESSION_SERVICE_H
#ifdef SECURITY_GUARD_AUTH_EVENT_ENABLE

#include <atomic>
#include <cstdint>
#include <string>

#include "ffrt.h"
#include "ffrt_inner.h"
#include "auth_provider_session_stub.h"
#include "iremote_object.h"
#include "nocopyable.h"

namespace OHOS::Security::SecurityGuard {
class AuthProviderSessionService : public AuthProviderSessionStub, public NoCopyable {
public:
    AuthProviderSessionService(pid_t callerPid, int32_t callerUid,
        const std::string &serviceId, const sptr<IRemoteObject> &callback);
    ~AuthProviderSessionService() override = default;

    // IPC 异步应答: 返回码承载校验结果（是否接受请求），最终阻断策略经 resultCallback 回调返回
    ErrCode RequestAuthResult(const AuthEventInfo &event, const sptr<IRemoteObject> &resultCallback) override;
    ErrCode Destroy() override;

    sptr<IRemoteObject> GetCallback() const { return callback_; }
    pid_t GetPid() const { return pid_; }
    int32_t GetUid() const { return uid_; }
    std::string GetServiceId() const { return serviceId_; }
    // 原子读写：MarkInvalid 在协调者锁内调用，入口路径与 ffrt 任务存在锁外读
    bool IsValid() const { return valid_.load(); }
    void MarkInvalid() { valid_.store(false); }
    // deathRecipient_ 并发契约：Set 仅在创建路径（协调者锁内）调用；Get/Take 在销毁路径调用，
    // 而 Destroy IPC 线程与 binder 死亡通知线程可并发到达，故用 deathRecipientMutex_ 互斥访问
    void SetDeathRecipient(const sptr<IRemoteObject::DeathRecipient> &recipient)
    {
        std::lock_guard<ffrt::mutex> lock(deathRecipientMutex_);
        deathRecipient_ = recipient;
    }
    sptr<IRemoteObject::DeathRecipient> GetDeathRecipient() const
    {
        std::lock_guard<ffrt::mutex> lock(deathRecipientMutex_);
        return deathRecipient_;
    }
    // 取走并置空（take-once）：并发清理路径下仅一个线程能取到非空引用，成员槽位的强引用
    // 恰好递减一次。若两条路径各自直接置空（sptr 赋值非原子：load 旧值 + DecRef + store），
    // double-DecRef 会使 recipient 提前析构，binder 注册表/临时 sptr 随后访问即 UAF（SA 崩溃）
    sptr<IRemoteObject::DeathRecipient> TakeDeathRecipient()
    {
        std::lock_guard<ffrt::mutex> lock(deathRecipientMutex_);
        sptr<IRemoteObject::DeathRecipient> recipient = deathRecipient_;
        deathRecipient_ = nullptr;
        return recipient;
    }

    // per-provider 并发请求计数（M6: 每 Provider 上限 128）
    size_t GetActiveRequestCount() const { return activeRequestCount_.load(); }
    void IncrementActiveRequest() { activeRequestCount_.fetch_add(1); }
    void DecrementActiveRequest()
    {
        if (activeRequestCount_.load() > 0) {
            activeRequestCount_.fetch_sub(1);
        }
    }
    // 原子地"检查并递增"并发计数，消除 TOCTOU（避免多线程同时通过校验后递增超限）
    // 返回 true 表示成功递增（未超 maxLimit），false 表示已达上限
    bool TryIncrementActiveRequest(size_t maxLimit)
    {
        size_t current = activeRequestCount_.load(std::memory_order_relaxed);
        while (current < maxLimit) {
            if (activeRequestCount_.compare_exchange_weak(current, current + 1,
                std::memory_order_relaxed, std::memory_order_relaxed)) {
                return true;
            }
        }
        return false;
    }

private:
    pid_t pid_ {};
    int32_t uid_ {};
    std::string serviceId_ {};
    sptr<IRemoteObject> callback_ {};
    std::atomic<bool> valid_ {true};  // 原子：锁内写、入口路径/ffrt 任务锁外读
    mutable ffrt::mutex deathRecipientMutex_ {};  // 保护 deathRecipient_ 并发读写（Destroy/死亡通知双路径）
    sptr<IRemoteObject::DeathRecipient> deathRecipient_ {};
    std::atomic<size_t> activeRequestCount_ {0};  // per-provider 并发请求计数
};

class AuthProviderSessionDeathRecipient : public IRemoteObject::DeathRecipient {
public:
    // wptr 避免与 AuthProviderSessionService::deathRecipient_ 形成循环引用
    // (Provider 强引用 Recipient，Recipient 若也强引用 Provider 则循环)
    explicit AuthProviderSessionDeathRecipient(wptr<AuthProviderSessionService> provider);
    ~AuthProviderSessionDeathRecipient() override = default;
    void OnRemoteDied(const wptr<IRemoteObject> &remote) override;
private:
    wptr<AuthProviderSessionService> provider_ {};
};
} // namespace OHOS::Security::SecurityGuard

#endif // SECURITY_GUARD_AUTH_EVENT_ENABLE
#endif // SECURITY_GUARD_AUTH_PROVIDER_SESSION_SERVICE_H

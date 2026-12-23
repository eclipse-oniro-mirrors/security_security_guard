/*
 * Copyright (c) 2023 Huawei Device Co., Ltd.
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

#ifndef SECURITY_GUARD_SECURITY_COLLECTOR_MANAGER_SERVICE_H
#define SECURITY_GUARD_SECURITY_COLLECTOR_MANAGER_SERVICE_H

#include <mutex>
#include <vector>
#include "nocopyable.h"
#include "system_ability.h"
#include "ffrt.h"
#include "security_collector_subscriber_manager.h"
#include "security_collector_manager_callback_proxy.h"
#include "security_collector_manager_stub.h"
#include "security_collector_define.h"
namespace OHOS::Security::SecurityCollector {
class SecurityCollectorManagerService : public SystemAbility, public SecurityCollectorManagerStub, public NoCopyable {
DECLARE_SYSTEM_ABILITY(SecurityCollectorManagerService);

public:
    class SubscriberDeathRecipient : public IRemoteObject::DeathRecipient {
    public:
        SubscriberDeathRecipient(wptr<SecurityCollectorManagerService> service) : service_(service) {}
        ~SubscriberDeathRecipient() override = default;
        void OnRemoteDied(const wptr<IRemoteObject> &remote) override ;
    private:
        wptr<SecurityCollectorManagerService> service_{};
    };
    SecurityCollectorManagerService(int32_t saId, bool runOnCreate);
    ~SecurityCollectorManagerService() override = default;
    void OnStart() override;
    void OnStop() override;
    int Dump(int fd, const std::vector<std::u16string>& args) override;
    void OnAddSystemAbility(int32_t systemAbilityId, const std::string& deviceId) override;
    void OnRemoveSystemAbility(int32_t systemAbilityId, const std::string& deviceId) override;

    int32_t Subscribe(const SecurityCollectorSubscribeInfo &subscribeInfo,
        const sptr<IRemoteObject> &callback) override;
    int32_t Unsubscribe(const sptr<IRemoteObject> &callback) override;
    int32_t CollectorStop(const SecurityCollectorSubscribeInfo &subscribeInfo,
        const sptr<IRemoteObject> &callback) override;
    int32_t CollectorStart(const SecurityCollectorSubscribeInfo &subscribeInfo,
        const sptr<IRemoteObject> &callback) override;
    int32_t QuerySecurityEvent(const std::vector<SecurityEventRuler> &rulers,
        std::vector<SecurityEvent> &events) override;
    int32_t QuerySecurityEventBatch(const std::vector<SecurityEventRuler> &rulers,
        std::vector<SecurityEvent> &events, std::vector<int64_t> &failedEventIds) override;
    static void ReportScSubscribeEvent(const ScSubscribeEvent &event);
    static void ReportScUnsubscribeEvent(const ScUnsubscribeEvent &event);
private:
    int32_t CollectorStartInner(const std::string &appName,
        const SecurityCollectorSubscribeInfo &subscribeInfo, const Event &event);
    static std::string GetAppName();
    // 接口调用方 uid 白名单校验（替代原 token 权限校验）：GetCallingUid 命中白名单才放行
    static bool IsCallerAllowed();
    // uid 白名单：空清单占位（当前拒绝所有调用方，补值即生效）
    static std::vector<int32_t> allowedUids;
    bool SetDeathRecipient(const sptr<IRemoteObject> &remote);
    void UnsetDeathRecipient(const sptr<IRemoteObject> &remote);
    bool CleanSubscriber(const sptr<IRemoteObject> &remote);
    void ExecuteOnNotifyByTask(const sptr<IRemoteObject> &remote, const Event &event);

    ffrt::mutex deathRecipientMutex_{};
    sptr<IRemoteObject::DeathRecipient> deathRecipient_{};
};
} // namespace OHOS::Security::SecurityCollector
#endif // SECURITY_GUARD_SECURITY_COLLECTOR_MANAGER_SERVICE_H

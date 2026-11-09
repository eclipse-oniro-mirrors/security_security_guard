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
#include <string>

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
}

bool AuthCoordinatorFuzzTest(const uint8_t *data, size_t size)
{
    FuzzedDataProvider fdp(data, size);
    pid_t callerPid = static_cast<pid_t>(fdp.ConsumeIntegral<int32_t>());
    int32_t callerUid = fdp.ConsumeIntegral<int32_t>();
    int64_t eventId = fdp.ConsumeIntegral<int64_t>();
    std::string serviceId = fdp.ConsumeRandomLengthString(64);
    std::string content = fdp.ConsumeRandomLengthString(256);
    int32_t authStrategy = fdp.ConsumeIntegral<int32_t>();

    sptr<IRemoteObject> cb(new (std::nothrow) FuzzRemoteObject());
    if (cb == nullptr) {
        return true;
    }

    auto &coordinator = AuthCoordinator::GetInstance();
    // 清理上次 fuzz 残留
    {
        std::lock_guard<ffrt::mutex> lock(coordinator.mutex_);
        coordinator.providerSessions_.clear();
        coordinator.routingContexts_.clear();
        for (auto &shard : coordinator.seqnumShards_) {
            shard.seqnumToCtx.clear();
        }
    }

    // fuzz CreateAuthProvider
    sptr<IRemoteObject> providerRemote = nullptr;
    int32_t ret = coordinator.CreateAuthProvider(callerPid, callerUid, cb, serviceId, providerRemote);

    if (ret == SUCCESS && providerRemote != nullptr) {
        auto *provider = static_cast<AuthProviderSessionService *>(providerRemote.GetRefPtr());
        // fuzz RequestAuthResult
        AuthEventInfo eventInfo(eventId, "v1", content);
        int32_t reqRet = coordinator.RequestAuthResult(provider, eventInfo, nullptr);
        (void)reqRet;
        // fuzz DestroyAuthProvider
        coordinator.DestroyAuthProvider(provider);
    }

    // fuzz SetAuthResult (session 通常为 null → BAD_PARAM)
    AuthEvent event(eventId, content);
    coordinator.SetAuthResult(nullptr, event, authStrategy);

    // fuzz NotifyClientStatusChanged（PR #543: 按 serviceId 过滤）
    coordinator.NotifyClientStatusChanged(content);

    // fuzz IsProviderAllowed
    AuthCoordinator::IsProviderAllowed();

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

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

#include "auth_provider_session_service.h"

#ifdef SECURITY_GUARD_AUTH_EVENT_ENABLE

#include <cinttypes>
#include "ipc_skeleton.h"
#ifdef HICOLLIE_ENABLE
#include "xcollie/xcollie_define.h"
#endif
#include "xcollie_utils.h"

#include "auth_coordinator.h"
#include "security_guard_define.h"
#include "security_guard_log.h"

namespace OHOS::Security::SecurityGuard {
namespace {
#ifdef HICOLLIE_ENABLE
constexpr uint32_t XCOLLIE_FLAG = OHOS::HiviewDFX::XCOLLIE_FLAG_LOG | OHOS::HiviewDFX::XCOLLIE_FLAG_RECOVERY;
#else
constexpr uint32_t XCOLLIE_FLAG = 0;
#endif
}

AuthProviderSessionService::AuthProviderSessionService(pid_t callerPid, int32_t callerUid,
    const std::string &serviceId, const sptr<IRemoteObject> &callback)
    : pid_(callerPid), uid_(callerUid), serviceId_(serviceId), callback_(callback)
{
}

// IPC 异步应答: 返回码承载校验结果（是否接受请求），最终阻断策略经 resultCallback 回调返回
// 权限/系统应用校验仅在 CreateAuthProvider 创建入口执行（会话 binder handle 只发给校验
// 通过的创建进程）；本方法为高频路径，逐调用重复 IsProviderAllowed 需 2~3 次 atm binder
// 往返，改由内核填充的 calling pid 绑定会话归属（不可伪造，即使 handle 泄露非创建进程
// 也无法调用），与 client 侧热路径 SetAuthResult 的"创建校验+会话绑定"模式对称。
// 运行期权限回收由会话生命周期兜底：权限变更伴随进程重启，DeathRecipient 自治清理。
ErrCode AuthProviderSessionService::RequestAuthResult(const AuthEventInfo &event,
    const sptr<IRemoteObject> &resultCallback)
{
    SGLOGI("eventId=%{public}" PRId64 ", serviceId=%{public}s", event.GetEventId(), serviceId_.c_str());
    if (!IsValid()) {
        SGLOGE("provider is invalid");
        return BAD_PARAM;
    }
    if (IPCSkeleton::GetCallingPid() != pid_) {
        SGLOGE("provider not belong to caller, callerPid=%{private}d, sessionPid=%{private}d",
            IPCSkeleton::GetCallingPid(), static_cast<int32_t>(pid_));
        return BAD_PARAM;
    }
    XCollie_Utils xcollie("SGIPC_RequestAuthResult", XCOLLIE_FLAG);
    return AuthCoordinator::GetInstance().RequestAuthResult(this, event, resultCallback);
}

// Provider 销毁（IDL 生成返回 ErrCode，实际不消费返回值）
ErrCode AuthProviderSessionService::Destroy()
{
    SGLOGI("Destroy, serviceId=%{public}s", serviceId_.c_str());
    int32_t code = AuthCoordinator::GetInstance().IsProviderAllowed();
    if (code != SUCCESS) {
        SGLOGE("permission denied");
        return code;
    }
    if (IPCSkeleton::GetCallingPid() != pid_) {
        SGLOGE("provider not belong to caller, callerPid=%{private}d, sessionPid=%{private}d",
            IPCSkeleton::GetCallingPid(), static_cast<int32_t>(pid_));
        return BAD_PARAM;
    }
    XCollie_Utils xcollie("SGIPC_DestroyAuthProvider", XCOLLIE_FLAG);
    AuthCoordinator::GetInstance().DestroyAuthProvider(this);
    return SUCCESS;
}
} // namespace OHOS::Security::SecurityGuard

#endif // SECURITY_GUARD_AUTH_EVENT_ENABLE

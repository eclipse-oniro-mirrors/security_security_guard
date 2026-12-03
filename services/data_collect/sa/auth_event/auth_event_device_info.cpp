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

#include "auth_event_device_info.h"

#ifdef SECURITY_GUARD_AUTH_EVENT_ENABLE

#include <memory>

#include "errors.h"
#include "os_account_manager.h"
#include "security_guard_define.h"
#include "security_guard_log.h"
#ifdef SECURITY_GUARD_ENABLE_DEVICE_ID
#include "device_manager.h"
#endif

namespace OHOS::Security::SecurityGuard {
#ifdef SECURITY_GUARD_ENABLE_DEVICE_ID
namespace {
    // 与通知类事件的注册名隔离，双方各自管理设备管理的注册与注销
    constexpr const char *AUTH_DEVICE_PKG_NAME = "ohos.security.securityguard.auth";

    class AuthDmInitCallback : public DistributedHardware::DmInitCallback {
    public:
        ~AuthDmInitCallback() override = default;
        void OnRemoteDied() override
        {
            // 设备管理服务死亡：失效注册态与数据态，下次获取时按需重建
            AuthEventDeviceInfo::GetInstance().Invalidate();
        };
    };
}
#endif

AuthEventDeviceInfo& AuthEventDeviceInfo::GetInstance()
{
    static AuthEventDeviceInfo instance;
    return instance;
}

// 订阅入口：与通知类事件同源的取数时机——订阅时刷新缓存，推送路径只读缓存不查询
void AuthEventDeviceInfo::Init()
{
    std::lock_guard<ffrt::mutex> lock(mutex_);
    int32_t userId = -1;
    int32_t code = AccountSA::OsAccountManager::GetForegroundOsAccountLocalId(userId);
    if (code != ERR_OK) {
        SGLOGE("GetForegroundOsAccountLocalId fail, code=%{public}d", code);
    } else {
        userId_ = userId;
    }
    FetchDeviceIdLocked();
}

// 推送路径只读缓存
int32_t AuthEventDeviceInfo::GetUserId()
{
    std::lock_guard<ffrt::mutex> lock(mutex_);
    return userId_;
}

// 推送路径只读缓存：仅缓存失效（首次或设备管理死亡后）按需补取一次
std::string AuthEventDeviceInfo::GetDeviceId()
{
#ifdef SECURITY_GUARD_ENABLE_DEVICE_ID
    std::lock_guard<ffrt::mutex> lock(mutex_);
    FetchDeviceIdLocked();
    return deviceId_;
#else
    return "";
#endif
}

// 设备管理取数（幂等）：注册 + 取本机 deviceId，成功后缓存复用
void AuthEventDeviceInfo::FetchDeviceIdLocked()
{
#ifdef SECURITY_GUARD_ENABLE_DEVICE_ID
    InitDeviceManagerLocked();
    if (!deviceManagerInited_ || deviceIdValid_) {
        return;
    }
    DistributedHardware::DmDeviceInfo deviceInfo {};
    int32_t ret = DistributedHardware::DeviceManager::GetInstance().GetLocalDeviceInfo(
        AUTH_DEVICE_PKG_NAME, deviceInfo);
    if (ret != SUCCESS) {
        SGLOGI("GetLocalDeviceInfo fail, code=%{public}d", ret);
        return;
    }
    deviceId_ = deviceInfo.deviceId;
    deviceIdValid_ = true;
#endif
}

// 设备管理注册（幂等）：已注册则跳过
void AuthEventDeviceInfo::InitDeviceManagerLocked()
{
#ifdef SECURITY_GUARD_ENABLE_DEVICE_ID
    if (deviceManagerInited_) {
        return;
    }
    auto callback = std::make_shared<AuthDmInitCallback>();
    int32_t ret = DistributedHardware::DeviceManager::GetInstance().InitDeviceManager(
        AUTH_DEVICE_PKG_NAME, callback);
    if (ret != SUCCESS) {
        SGLOGI("InitDeviceManager fail, code=%{public}d", ret);
        return;
    }
    deviceManagerInited_ = true;
#endif
}

void AuthEventDeviceInfo::Invalidate()
{
#ifdef SECURITY_GUARD_ENABLE_DEVICE_ID
    // 设备管理服务死亡后服务端注册表丢失：注册态与数据态须同时失效，仅重试取数不收敛
    std::lock_guard<ffrt::mutex> lock(mutex_);
    InvalidateLocked();
#endif
}

void AuthEventDeviceInfo::DeInit()
{
    std::lock_guard<ffrt::mutex> lock(mutex_);
    userId_ = -1;
    InvalidateLocked();
#ifdef SECURITY_GUARD_ENABLE_DEVICE_ID
    int32_t ret = DistributedHardware::DeviceManager::GetInstance().UnInitDeviceManager(AUTH_DEVICE_PKG_NAME);
    if (ret != SUCCESS) {
        SGLOGE("UnInitDeviceManager fail, code=%{public}d", ret);
    }
#endif
}

void AuthEventDeviceInfo::InvalidateLocked()
{
    deviceManagerInited_ = false;
    deviceIdValid_ = false;
    deviceId_ = "";
}
} // namespace OHOS::Security::SecurityGuard

#endif // SECURITY_GUARD_AUTH_EVENT_ENABLE

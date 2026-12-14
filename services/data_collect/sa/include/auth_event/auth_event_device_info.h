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

#ifndef SECURITY_GUARD_AUTH_EVENT_DEVICE_INFO_H
#define SECURITY_GUARD_AUTH_EVENT_DEVICE_INFO_H
#ifdef SECURITY_GUARD_AUTH_EVENT_ENABLE

#include <cstdint>
#include <string>

#include "ffrt_inner.h"
#include "nocopyable.h"

namespace OHOS::Security::SecurityGuard {
// 阻断事件模块自有的 userId/deviceId 获取工具：取数来源与通知类事件一致
// （前台账号 OsAccountManager、本机 deviceId DeviceManager），缓存与生命周期相互独立。
// 取数时机与通知类事件一致：auth 事件订阅入口刷新缓存（Init），事件推送只读缓存不查询
class AuthEventDeviceInfo {
public:
    static AuthEventDeviceInfo& GetInstance();

    // auth 事件订阅入口调用：获取 userId/deviceId 刷新缓存（获取失败保留上次缓存值）
    void Init();
    // 只读缓存：返回订阅时获取的前台账号 ID（订阅时获取失败保持上次值，可能为 -1）
    int32_t GetUserId();
    // 只读缓存：返回本机 deviceId（缓存失效时按需补取一次；未启用 device_id 特性返回空串）
    std::string GetDeviceId();
    // 设备管理服务死亡时调用：同时失效注册态与数据态，下次获取时按需重建
    void Invalidate();
    // SA 停止时调用：注销设备管理注册并失效缓存
    void DeInit();

private:
    AuthEventDeviceInfo() = default;
    ~AuthEventDeviceInfo() = default;
    DISALLOW_COPY_AND_MOVE(AuthEventDeviceInfo);

    void InitDeviceManagerLocked();
    void FetchDeviceIdLocked();
    void InvalidateLocked();

    ffrt::mutex mutex_ {};
    int32_t userId_ {-1};
    std::string deviceId_ {};
    bool deviceIdValid_ {false};
    bool deviceManagerInited_ {false};
};
} // namespace OHOS::Security::SecurityGuard

#endif // SECURITY_GUARD_AUTH_EVENT_ENABLE
#endif // SECURITY_GUARD_AUTH_EVENT_DEVICE_INFO_H

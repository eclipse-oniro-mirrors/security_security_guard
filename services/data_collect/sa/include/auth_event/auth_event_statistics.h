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

#ifndef SECURITY_GUARD_AUTH_EVENT_STATISTICS_H
#define SECURITY_GUARD_AUTH_EVENT_STATISTICS_H
#ifdef SECURITY_GUARD_AUTH_EVENT_ENABLE

#include <atomic>
#include <cstdint>
#include <map>
#include <memory>
#include "ffrt.h"
#include "ffrt_inner.h"
#include "security_guard_log.h"

namespace OHOS::Security::SecurityGuard {

// 阻断框架按 eventId 维护的可观测性计数器（5min 周期打印增量）
// 用于证明"接收到的数据量与发出去的数据量没有丢失"：
//   端到端完整性: recvRequest == notifyResult（每个受理请求最终都有结果回写）
//   IPC 入口拒绝: recvRequestReject（IPC 入口被拒，未进入处理流程）
//   分发完整性:   dispatch - dispatchFail = 实际推达 Client 数
//   回填完整性:   reply + 超时补回填 = 实际推达数（超时不经 RecordClientResult）
struct AuthEventStats {
    std::atomic<uint64_t> recvRequestCount {0};        // 接收: Provider 上报受理请求数（进入处理流程）
    std::atomic<uint64_t> recvRequestRejectCount {0}; // 接收: IPC 入口被拒数（未进入处理流程）
    std::atomic<uint64_t> dispatchCount {0};          // 发出: 推送 Client 的 OnAuthEvent 总数
    std::atomic<uint64_t> dispatchFailCount {0};       // 发出: 推送失败数（proxy null 或 ret!=SUCCESS）
    std::atomic<uint64_t> replyCount {0};             // 接收: Client 回填 SetAuthResult 数
    std::atomic<uint64_t> notifyResultCount {0};     // 发出: 回写 Provider 的 OnAuthResult 成功数
};

class AuthEventStatistics final {
public:
    static AuthEventStatistics &GetInstance();

    // 按 eventId 维护的计数器
    void IncrementRecvRequest(int64_t eventId);
    void IncrementRecvRequestReject(int64_t eventId);
    void IncrementDispatch(int64_t eventId);
    void IncrementDispatchFail(int64_t eventId);
    void IncrementReply(int64_t eventId);
    void IncrementNotifyResult(int64_t eventId);

    // 由 DataStatistics::RunLoop 周期调用，打印增量并 reset
    // （复用 DataStatistics 线程，不另起线程）
    void DumpAndReset();

private:
    AuthEventStatistics() = default;
    ~AuthEventStatistics() = default;
    AuthEventStatistics(const AuthEventStatistics &) = delete;
    AuthEventStatistics &operator=(const AuthEventStatistics &) = delete;

    // 懒加载获取某 eventId 的计数器；statsMutex_ 仅保护 map 插入，atomic 读写不持锁
    AuthEventStats *GetOrInitEventStats(int64_t eventId);

    ffrt::mutex statsMutex_;
    std::map<int64_t, std::unique_ptr<AuthEventStats>> eventStatsMap_;
};
} // namespace OHOS::Security::SecurityGuard

#endif // SECURITY_GUARD_AUTH_EVENT_ENABLE
#endif // SECURITY_GUARD_AUTH_EVENT_STATISTICS_H

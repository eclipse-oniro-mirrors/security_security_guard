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

#ifdef SECURITY_GUARD_AUTH_EVENT_ENABLE

#include <cstdint>
#include <cinttypes>
#include <memory>
#include <mutex>
#include "ffrt.h"
#include "security_guard_log.h"
#include "auth_event_statistics.h"

namespace OHOS::Security::SecurityGuard {

AuthEventStatistics &AuthEventStatistics::GetInstance()
{
    static AuthEventStatistics instance;
    return instance;
}

AuthEventStats *AuthEventStatistics::GetOrInitEventStats(int64_t eventId)
{
    std::lock_guard<ffrt::mutex> lock(statsMutex_);
    auto it = eventStatsMap_.find(eventId);
    if (it != eventStatsMap_.end()) {
        return it->second.get();
    }
    auto stats = std::make_unique<AuthEventStats>();
    AuthEventStats *ptr = stats.get();
    eventStatsMap_[eventId] = std::move(stats);
    return ptr;
}

void AuthEventStatistics::IncrementRecvRequest(int64_t eventId)
{
    AuthEventStats *stats = GetOrInitEventStats(eventId);
    if (stats != nullptr) {
        stats->recvRequestCount.fetch_add(1);
    }
}

void AuthEventStatistics::IncrementRecvRequestReject(int64_t eventId)
{
    AuthEventStats *stats = GetOrInitEventStats(eventId);
    if (stats != nullptr) {
        stats->recvRequestRejectCount.fetch_add(1);
    }
}

void AuthEventStatistics::IncrementDispatch(int64_t eventId)
{
    AuthEventStats *stats = GetOrInitEventStats(eventId);
    if (stats != nullptr) {
        stats->dispatchCount.fetch_add(1);
    }
}

void AuthEventStatistics::IncrementDispatchFail(int64_t eventId)
{
    AuthEventStats *stats = GetOrInitEventStats(eventId);
    if (stats != nullptr) {
        stats->dispatchFailCount.fetch_add(1);
    }
}

void AuthEventStatistics::IncrementReply(int64_t eventId)
{
    AuthEventStats *stats = GetOrInitEventStats(eventId);
    if (stats != nullptr) {
        stats->replyCount.fetch_add(1);
    }
}

void AuthEventStatistics::IncrementNotifyResult(int64_t eventId)
{
    AuthEventStats *stats = GetOrInitEventStats(eventId);
    if (stats != nullptr) {
        stats->notifyResultCount.fetch_add(1);
    }
}

void AuthEventStatistics::DumpAndReset()
{
    // 按 eventId 增量（打印后 reset 为 0，下一周期统计增量）
    std::lock_guard<ffrt::mutex> statsLock(statsMutex_);
    for (auto &[eventId, stats] : eventStatsMap_) {
        uint64_t recvRequest = stats->recvRequestCount.exchange(0);
        uint64_t recvRequestReject = stats->recvRequestRejectCount.exchange(0);
        uint64_t dispatch = stats->dispatchCount.exchange(0);
        uint64_t dispatchFail = stats->dispatchFailCount.exchange(0);
        uint64_t reply = stats->replyCount.exchange(0);
        uint64_t notifyResult = stats->notifyResultCount.exchange(0);
        if (recvRequest == 0 && recvRequestReject == 0 && dispatch == 0 &&
            dispatchFail == 0 && reply == 0 && notifyResult == 0) {
            continue;  // 只打印非全零的 eventId
        }
        SGLOGI("AuthEventStats eventId=%{public}" PRId64
               " recvRequest=%{public}" PRIu64 " recvRequestReject=%{public}" PRIu64
               " dispatch=%{public}" PRIu64 " dispatchFail=%{public}" PRIu64
               " reply=%{public}" PRIu64 " notifyResult=%{public}" PRIu64,
               eventId, recvRequest, recvRequestReject, dispatch, dispatchFail, reply, notifyResult);
    }
}
} // namespace OHOS::Security::SecurityGuard

#endif // SECURITY_GUARD_AUTH_EVENT_ENABLE

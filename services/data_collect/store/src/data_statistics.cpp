/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include <atomic>
#include <cstdint>
#include <cinttypes>
#include <chrono>
#include <mutex>
#include <string>
#include "ffrt.h"
#include "ffrt_inner.h"
#include "security_guard_log.h"
#include "data_statistics.h"
#ifdef SECURITY_GUARD_AUTH_EVENT_ENABLE
#include "auth_event_statistics.h"
#endif

namespace OHOS::Security::SecurityGuard {

DataStatistics &DataStatistics::GetInstance()
{
    static DataStatistics instance;
    return instance;
}

EventStats *DataStatistics::GetOrInitEventStats(int64_t eventId)
{
    std::lock_guard<ffrt::mutex> lock(statsMutex_);
    auto it = eventStatsMap_.find(eventId);
    if (it != eventStatsMap_.end()) {
        return it->second.get();
    }
    auto stats = std::make_unique<EventStats>();
    EventStats *ptr = stats.get();
    eventStatsMap_[eventId] = std::move(stats);
    return ptr;
}

void DataStatistics::IncrementRecv(int64_t eventId)
{
    EventStats *stats = GetOrInitEventStats(eventId);
    if (stats != nullptr) {
        stats->recvCount.fetch_add(1);
    }
}

void DataStatistics::IncrementTokenDrop(int64_t eventId)
{
    EventStats *stats = GetOrInitEventStats(eventId);
    if (stats != nullptr) {
        stats->tokenDropCount.fetch_add(1);
    }
}

void DataStatistics::IncrementQueueDrop(int64_t eventId)
{
    EventStats *stats = GetOrInitEventStats(eventId);
    if (stats != nullptr) {
        stats->queueDropCount.fetch_add(1);
    }
}

void DataStatistics::IncrementPublish(int64_t eventId)
{
    EventStats *stats = GetOrInitEventStats(eventId);
    if (stats != nullptr) {
        stats->publishCount.fetch_add(1);
    }
}

DataStatistics::DataStatistics()
{
    running_ = true;
    loopThread_ = ffrt::thread([this]() { RunLoop(); });
}

DataStatistics::~DataStatistics()
{
    {
        std::lock_guard<ffrt::mutex> lock(mutex_);
        running_ = false;
    }
    cv_.notify_all();
    if (loopThread_.joinable()) {
        loopThread_.join();
    }
}

void DataStatistics::RunLoop()
{
    constexpr int64_t PRINT_INTERVAL_SECONDS = 300;
    std::unique_lock<ffrt::mutex> lock(mutex_);
    while (running_) {
        cv_.wait_for(lock, std::chrono::seconds(PRINT_INTERVAL_SECONDS),
            [this]() { return !running_; });
        if (!running_) {
            break;
        }

        // 审计事件按 eventId 增量（打印后 reset 为 0，下一周期统计增量）
        {
            std::lock_guard<ffrt::mutex> statsLock(statsMutex_);
            for (auto &[eventId, stats] : eventStatsMap_) {
                uint64_t recv = stats->recvCount.exchange(0);
                uint64_t tokenDrop = stats->tokenDropCount.exchange(0);
                uint64_t queueDrop = stats->queueDropCount.exchange(0);
                uint64_t publish = stats->publishCount.exchange(0);
                if (recv == 0 && tokenDrop == 0 && queueDrop == 0 && publish == 0) {
                    continue;  // 只打印非全零的 eventId
                }
                SGLOGI("EventStats eventId=%{public}" PRId64 " recv=%{public}" PRIu64
                       " tokenDrop=%{public}" PRIu64 " queueDrop=%{public}" PRIu64
                       " publish=%{public}" PRIu64,
                       eventId, recv, tokenDrop, queueDrop, publish);
            }
        }
#ifdef SECURITY_GUARD_AUTH_EVENT_ENABLE
        // 阻断框架按 eventId 增量（复用 DataStatistics 线程，不另起线程）
        AuthEventStatistics::GetInstance().DumpAndReset();
#endif
    }
}
} // namespace OHOS::Security::SecurityGuard
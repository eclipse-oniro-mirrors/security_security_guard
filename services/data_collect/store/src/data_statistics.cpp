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
#include <set>
#include <sstream>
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

void DataStatistics::SetCollectorStatsProvider(std::function<std::unordered_map<int64_t, uint64_t>()> provider)
{
    std::lock_guard<ffrt::mutex> lock(mutex_);
    collectorStatsProvider_ = provider;
}

std::unordered_map<int64_t, uint64_t> DataStatistics::PullCollectorStats()
{
    if (collectorStatsProvider_ == nullptr) {
        return {};
    }
    return collectorStatsProvider_();
}

std::map<int64_t, DataStatistics::WindowStats> DataStatistics::SnapshotWindow(
    const std::unordered_map<int64_t, uint64_t> &collectRecv)
{
    std::map<int64_t, WindowStats> windows {};
    std::lock_guard<ffrt::mutex> statsLock(statsMutex_);
    // eventId 升序并集：仅采集器侧有增量的 eventId 也纳入（recv=0，采集器收到而框架没收到的关键场景）
    std::set<int64_t> eventIds;
    for (const auto &item : eventStatsMap_) {
        eventIds.insert(item.first);
    }
    for (const auto &item : collectRecv) {
        if (item.second != 0) {
            eventIds.insert(item.first);
        }
    }
    for (int64_t eventId : eventIds) {
        WindowStats window {};
        auto it = eventStatsMap_.find(eventId);
        if (it != eventStatsMap_.end()) {
            window.recv = it->second->recvCount.exchange(0);
            window.tokenDrop = it->second->tokenDropCount.exchange(0);
            window.queueDrop = it->second->queueDropCount.exchange(0);
            window.publish = it->second->publishCount.exchange(0);
        }
        auto collectIt = collectRecv.find(eventId);
        if (collectIt != collectRecv.end()) {
            window.collectRecv = collectIt->second;
        }
        if (window.recv == 0 && window.collectRecv == 0 && window.tokenDrop == 0
            && window.queueDrop == 0 && window.publish == 0) {
            continue;
        }
        windows[eventId] = window;
    }
    return windows;
}

std::map<int64_t, std::string> DataStatistics::ReportWindow(
    const std::unordered_map<int64_t, uint64_t> &collectRecv)
{
    std::map<int64_t, WindowStats> windows = SnapshotWindow(collectRecv);
    std::map<int64_t, std::string> lines {};
    for (const auto &[eventId, window] : windows) {
        std::stringstream ss;
        ss << "EventStats eventId=" << eventId << " collectRecv=" << window.collectRecv
            << " recv=" << window.recv << " tokenDrop=" << window.tokenDrop
            << " queueDrop=" << window.queueDrop << " publish=" << window.publish;
        lines[eventId] = ss.str();
        SGLOGI("%{public}s", lines[eventId].c_str());
    }
    return lines;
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

        // 打印前先经 provider 拉取采集器增量（调用时仅持 mutex_，不持 statsMutex_），
        // 与框架侧计数在同一窗口合并为单行打印，窗口天然对齐
        std::unordered_map<int64_t, uint64_t> collectRecv = PullCollectorStats();
        (void)ReportWindow(collectRecv);
#ifdef SECURITY_GUARD_AUTH_EVENT_ENABLE
        // 阻断框架按 eventId 增量（复用 DataStatistics 线程，不另起线程）
        AuthEventStatistics::GetInstance().DumpAndReset();
#endif
    }
}
} // namespace OHOS::Security::SecurityGuard
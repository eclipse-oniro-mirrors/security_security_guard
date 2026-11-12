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

#ifndef DATA_STATISTICS_H
#define DATA_STATISTICS_H

#include <atomic>
#include <cstdint>
#include <map>
#include <memory>
#include "ffrt.h"
#include "ffrt_inner.h"
#include "security_guard_log.h"

namespace OHOS::Security::SecurityGuard {

// 按 eventId 维护的可观测性计数器（5min 周期打印增量）
struct EventStats {
    std::atomic<uint64_t> recvCount {0};        // 事件进入框架处理流程数
    std::atomic<uint64_t> tokenDropCount {0};   // 令牌桶丢弃数
    std::atomic<uint64_t> queueDropCount {0};   // 任务队列丢弃数
    std::atomic<uint64_t> publishCount {0};     // publish 触发数
};

class DataStatistics final {
public:
    static DataStatistics &GetInstance();

    // 按 eventId 维护的计数器（5min 周期打印增量后 reset）
    void IncrementRecv(int64_t eventId);
    void IncrementTokenDrop(int64_t eventId);
    void IncrementQueueDrop(int64_t eventId);
    void IncrementPublish(int64_t eventId);

private:
    DataStatistics();
    ~DataStatistics();
    DataStatistics(const DataStatistics &) = delete;
    DataStatistics &operator=(const DataStatistics &) = delete;

    void RunLoop();
    // 懒加载获取某 eventId 的计数器；statsMutex_ 仅保护 map 插入，atomic 读写不持锁
    EventStats *GetOrInitEventStats(int64_t eventId);

    std::atomic<bool> running_ { false };
    ffrt::thread loopThread_;
    ffrt::mutex mutex_;
    ffrt::condition_variable cv_;

    ffrt::mutex statsMutex_;
    std::map<int64_t, std::unique_ptr<EventStats>> eventStatsMap_;
};
} // namespace OHOS::Security::SecurityGuard
#endif // DATA_STATISTICS_H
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
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <unordered_map>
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

    // 采集器收包统计拉取入口注入（拉模式）：由 ADSM 初始化时注册，内部转调
    // DataCollection::QueryCollectorsStats；RunLoop 每窗口打印前经其拉取增量
    void SetCollectorStatsProvider(std::function<std::unordered_map<int64_t, uint64_t>()> provider);

private:
    DataStatistics();
    ~DataStatistics();
    DataStatistics(const DataStatistics &) = delete;
    DataStatistics &operator=(const DataStatistics &) = delete;

    void RunLoop();
    // 懒加载获取某 eventId 的计数器；statsMutex_ 仅保护 map 插入，atomic 读写不持锁
    EventStats *GetOrInitEventStats(int64_t eventId);
    // 经 provider 拉取采集器增量，provider 未注册时返回空 map；调用方需持有 mutex_
    //（provider 内部会取 DataCollection 的 opMutex_，锁序 mutex_ → opMutex_ 无环且不持 statsMutex_）
    std::unordered_map<int64_t, uint64_t> PullCollectorStats();
    // 窗口快照值：框架计数与采集器增量的合并视图
    struct WindowStats {
        uint64_t recv {0};
        uint64_t collectRecv {0};
        uint64_t tokenDrop {0};
        uint64_t queueDrop {0};
        uint64_t publish {0};
    };
    // statsMutex_ 下取窗口快照：eventId 升序并集（含仅采集器侧有增量的 eventId）、计数清零、五字段全零跳过
    std::map<int64_t, WindowStats> SnapshotWindow(const std::unordered_map<int64_t, uint64_t> &collectRecv);
    // 窗口打印：快照格式化为 per-eventId 单行并打点，返回实际打印的行（供单测断言合并与格式）；
    // 格式化与打印在锁外（statsMutex_ 为 Increment* 热路径共用锁）
    std::map<int64_t, std::string> ReportWindow(const std::unordered_map<int64_t, uint64_t> &collectRecv);

    std::atomic<bool> running_ { false };
    ffrt::thread loopThread_;
    ffrt::mutex mutex_;
    ffrt::condition_variable cv_;

    // collectorStatsProvider_ 的读写均在 mutex_ 下（RunLoop 唤醒段调用、注册入口赋值）
    std::function<std::unordered_map<int64_t, uint64_t>()> collectorStatsProvider_;
    ffrt::mutex statsMutex_;
    std::map<int64_t, std::unique_ptr<EventStats>> eventStatsMap_;
};
} // namespace OHOS::Security::SecurityGuard
#endif // DATA_STATISTICS_H
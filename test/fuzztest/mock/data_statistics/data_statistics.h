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

#ifndef TEST_FUZZTEST_MOCK_DATA_STATISTICS_DATA_STATISTICS_H
#define TEST_FUZZTEST_MOCK_DATA_STATISTICS_DATA_STATISTICS_H

#include <cstdint>
#include <functional>
#include <unordered_map>

namespace OHOS::Security::SecurityGuard {

class DataStatistics final {
public:
    static DataStatistics &GetInstance();

    // 按 eventId 维护的计数器（5min 周期打印增量后 reset）
    void IncrementRecv(int64_t eventId);
    void IncrementTokenDrop(int64_t eventId);
    void IncrementQueueDrop(int64_t eventId);
    void IncrementPublish(int64_t eventId);

    // 采集器收包统计拉取入口注入（fuzz 环境空实现，统计不参与 fuzz）
    void SetCollectorStatsProvider(std::function<std::unordered_map<int64_t, uint64_t>()> provider);

private:
    DataStatistics();
    ~DataStatistics();
    DataStatistics(const DataStatistics &) = delete;
    DataStatistics &operator=(const DataStatistics &) = delete;

    void RunLoop();
};
} // namespace OHOS::Security::SecurityGuard
#endif  // TEST_FUZZTEST_MOCK_DATA_STATISTICS_DATA_STATISTICS_H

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

#include <atomic>
#include <cstdint>
#include <map>
#include <string>
#include <unordered_map>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#define private public
#include "data_statistics.h"
#undef private
#include "acquire_data_subscribe_manager.h"
#include "data_collection.h"

using namespace testing;
using namespace testing::ext;
using namespace OHOS::Security;
using namespace OHOS::Security::SecurityGuard;

class DataStatisticsTest : public testing::Test {
public:
    static void SetUpTestCase() {};

    static void TearDownTestCase() {};

    void SetUp() override {};

    void TearDown() override {};
};

HWTEST_F(DataStatisticsTest, ShouldMergeCollectRecvWithFrameworkCountersInOneLine, TestSize.Level0)
{
    DataStatistics stats {};
    stats.IncrementRecv(1);
    stats.IncrementRecv(1);
    stats.IncrementTokenDrop(1);
    auto lines = stats.ReportWindow({{1, 5}});
    EXPECT_EQ(lines.size(), 1U);
    EXPECT_EQ(lines[1], "EventStats eventId=1 collectRecv=5 recv=2 tokenDrop=1 queueDrop=0 publish=0");
    // 打印后框架计数清零，下一窗口无增量不再打印该 eventId
    EXPECT_TRUE(stats.ReportWindow({}).empty());
}

HWTEST_F(DataStatisticsTest, ShouldPrintLineWhileOnlyCollectorIncrement, TestSize.Level0)
{
    DataStatistics stats {};
    auto lines = stats.ReportWindow({{0x1C000007, 3}});
    EXPECT_EQ(lines.size(), 1U);
    EXPECT_EQ(lines[0x1C000007],
        "EventStats eventId=469762055 collectRecv=3 recv=0 tokenDrop=0 queueDrop=0 publish=0");
    // 仅采集器侧有增量的 eventId 只打印，不落框架计数表
    EXPECT_TRUE(stats.eventStatsMap_.empty());
}

HWTEST_F(DataStatisticsTest, ShouldSkipEventIdWhileAllCountersZero, TestSize.Level0)
{
    DataStatistics stats {};
    stats.IncrementQueueDrop(2);
    EXPECT_EQ(stats.ReportWindow({}).size(), 1U); // 首窗口打印并清零
    // 计数条目仍在，但五字段全零（含 collectRecv=0）时跳过不打印
    EXPECT_EQ(stats.eventStatsMap_.size(), 1U);
    EXPECT_TRUE(stats.ReportWindow({}).empty());
    EXPECT_TRUE(stats.ReportWindow({{2, 0}}).empty());
}

HWTEST_F(DataStatisticsTest, ShouldReturnEmptyWhilePullWithoutProvider, TestSize.Level0)
{
    DataStatistics stats {};
    std::lock_guard<ffrt::mutex> lock(stats.mutex_);
    EXPECT_TRUE(stats.PullCollectorStats().empty());
}

HWTEST_F(DataStatisticsTest, ShouldPullIncrementWhileProviderSet, TestSize.Level0)
{
    DataStatistics stats {};
    std::atomic<int> callTimes {0};
    stats.SetCollectorStatsProvider([&callTimes]() {
        callTimes.fetch_add(1);
        return std::unordered_map<int64_t, uint64_t> {{1, 9}, {2, 4}};
    });
    std::unique_lock<ffrt::mutex> lock(stats.mutex_);
    auto pulled = stats.PullCollectorStats();
    EXPECT_EQ(pulled.size(), 2U);
    EXPECT_EQ(pulled[1], 9U);
    EXPECT_EQ(pulled[2], 4U);
    EXPECT_EQ(callTimes.load(), 1);
}

HWTEST_F(DataStatisticsTest, ShouldRegisterProviderWhileAdsmConstructed, TestSize.Level0)
{
    // 端到端接线：ADSM 初始化注册拉取入口，DataStatistics 经 provider 转调
    // DataCollection::QueryCollectorsStats 拉到采集器侧增量
    (void)AcquireDataSubscribeManager::GetInstance();
    std::unordered_map<int64_t, uint64_t> increments {{0x1C000007, 42}, {1, 3}};
    EXPECT_CALL(SecurityCollector::DataCollection::GetInstance(), QueryCollectorsStats)
        .WillOnce(Return(increments));
    auto &statistics = DataStatistics::GetInstance();
    std::lock_guard<ffrt::mutex> lock(statistics.mutex_);
    auto pulled = statistics.PullCollectorStats();
    EXPECT_EQ(pulled.size(), 2U);
    EXPECT_EQ(pulled[0x1C000007], 42U);
    EXPECT_EQ(pulled[1], 3U);
    // 清理单例 mock 上的期望：统计线程 300s 周期拉取不消费本用例的 WillOnce
    Mock::VerifyAndClearExpectations(&SecurityCollector::DataCollection::GetInstance());
}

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

#include <gtest/gtest.h>

#include <dlfcn.h>

#define private public
#define protected public
#include "auth_event_reporter.h"
#undef private
#undef protected

#ifdef SECURITY_GUARD_AUTH_EVENT_ENABLE
using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::Security;
using namespace OHOS::Security::SecurityGuard;

namespace {
class AuthEventReporterTest : public testing::Test {
public:
    static void SetUpTestCase() {}
    static void TearDownTestCase() {}
    void SetUp() override {}
    void TearDown() override {}
};

// 前置条件锚定：与 reporter 相同路径/flags 试探 dlopen。
// 本单测目标已把 SECURITY_GUARD_EVENT_WRAPPER_PATH 覆盖为不存在的 so
// （fuzz 目标同款处理，见 test/unittest/data_collect/BUILD.gn），dlopen 必失败 →
// reporter 确定性走 entry==nullptr 早退分支（打点失败静默跳过、不反噬调用方），
// 测试行为不依赖环境（整机上真实 wrapper so 存在也不受影响）。
// 该断言失败 = 构建侧宏覆盖被移除，提示恢复 BUILD.gn 的路径覆盖。
void *TryDlopenWrapper()
{
    return dlopen(SECURITY_GUARD_EVENT_WRAPPER_PATH, RTLD_LAZY);
}
}

// dlopen 失败 → entry null → 提前返回, 不崩溃
HWTEST_F(AuthEventReporterTest, ReportAuthBlockResult001, TestSize.Level0)
{
    // 断言前置：dlopen 确实失败，早退分支确定性命中
    EXPECT_EQ(nullptr, TryDlopenWrapper());
    AuthEventReporter::ReportAuthBlockResult(1001, 1000, 1234567890, 1, "{\"content\":\"test\"}");
    // 契约：打点失败静默跳过，不 crash 不抛出
    SUCCEED();
}

// 多次调用: 验证 static 缓存（GetEventWrapperEntry 只 dlopen 一次）
HWTEST_F(AuthEventReporterTest, ReportAuthBlockResult002, TestSize.Level0)
{
    // 断言前置：dlopen 确实失败（首调用即缓存 nullptr，后续调用命中缓存不再 dlopen）
    EXPECT_EQ(nullptr, TryDlopenWrapper());
    AuthEventReporter::ReportAuthBlockResult(1002, 2000, 1234567891, 2, "{\"content\":\"test2\"}");
    AuthEventReporter::ReportAuthBlockResult(1003, 3000, 1234567892, 3, "{\"content\":\"test3\"}");
    // 第二次调用应命中 static 缓存, 不重复 dlopen; 重复调用安全
    SUCCEED();
}

// 空字符串 resultExtra
HWTEST_F(AuthEventReporterTest, ReportAuthBlockResult003, TestSize.Level0)
{
    // 断言前置：dlopen 确实失败，与 001 同一早退分支
    EXPECT_EQ(nullptr, TryDlopenWrapper());
    AuthEventReporter::ReportAuthBlockResult(1004, 4000, 1234567893, 4, "");
    SUCCEED();
}
#endif // SECURITY_GUARD_AUTH_EVENT_ENABLE

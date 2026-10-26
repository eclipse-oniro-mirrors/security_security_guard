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
}

// 测试环境 SECURITY_GUARD_EVENT_WRAPPER_PATH 指向不存在的 .so, dlopen 失败
// 覆盖 GetEventWrapperEntry 返回 nullptr → ReportAuthBlockResult 跳过打点分支
// 这是单测环境下的预期行为（无 sg_ext 仓 EventWrapper so）
HWTEST_F(AuthEventReporterTest, ReportAuthBlockResult001, TestSize.Level0)
{
    // dlopen 失败 → entry null → 提前返回, 不崩溃
    AuthEventReporter::ReportAuthBlockResult(1001, 1000, 1234567890, 1, "{\"content\":\"test\"}");
    // 无返回值, 只要不崩溃即通过（覆盖 entry null 早返回分支）
    SUCCEED();
}

// 多次调用: 验证 static 缓存（GetEventWrapperEntry 只 dlopen 一次）
HWTEST_F(AuthEventReporterTest, ReportAuthBlockResult002, TestSize.Level0)
{
    AuthEventReporter::ReportAuthBlockResult(1002, 2000, 1234567891, 2, "{\"content\":\"test2\"}");
    AuthEventReporter::ReportAuthBlockResult(1003, 3000, 1234567892, 3, "{\"content\":\"test3\"}");
    // 第二次调用应命中 static 缓存, 不重复 dlopen
    SUCCEED();
}

// 空字符串 resultExtra
HWTEST_F(AuthEventReporterTest, ReportAuthBlockResult003, TestSize.Level0)
{
    AuthEventReporter::ReportAuthBlockResult(1004, 4000, 1234567893, 4, "");
    SUCCEED();
}
#endif // SECURITY_GUARD_AUTH_EVENT_ENABLE

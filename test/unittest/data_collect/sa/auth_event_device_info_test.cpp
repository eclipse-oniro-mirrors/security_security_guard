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
#include "gmock/gmock.h"

#define private public
#include "auth_event_device_info.h"
#undef private

#include "errors.h"
#include "ffrt_inner.h"
#include "os_account_manager.h"

using namespace testing;
using namespace testing::ext;
using namespace OHOS::Security::SecurityGuard;
using namespace OHOS;
// mock os_account_manager.h 的 mutex_ 静态成员在本测试文件内补定义（SA 单测二进制内唯一）
namespace OHOS {
ffrt::mutex AccountSA::OsAccountManager::mutex_ {};
} // namespace OHOS

namespace {
class AuthEventDeviceInfoTest : public testing::Test {
public:
    static void SetUpTestCase() {}
    static void TearDownTestCase() {}

    void SetUp() override
    {
        AccountSA::OsAccountManager::DelInterface();
        auto &info = AuthEventDeviceInfo::GetInstance();
        std::lock_guard<ffrt::mutex> lock(info.mutex_);
        info.userId_ = -1;
        info.deviceId_ = "";
        info.deviceIdValid_ = false;
        info.deviceManagerInited_ = false;
    }

    void TearDown() override { AccountSA::OsAccountManager::DelInterface(); }
};

HWTEST_F(AuthEventDeviceInfoTest, InitUserIdSuccess001, TestSize.Level0)
{
    EXPECT_CALL(*AccountSA::OsAccountManager::GetInterface(), GetForegroundOsAccountLocalId(_))
        .WillOnce(DoAll(SetArgReferee<0>(100), Return(ERR_OK)));
    auto &info = AuthEventDeviceInfo::GetInstance();
    info.Init();
    // 推送路径只读缓存，不再触发查询
    EXPECT_EQ(100, info.GetUserId());
    EXPECT_EQ(100, info.GetUserId());
}

HWTEST_F(AuthEventDeviceInfoTest, InitUserIdFail001, TestSize.Level0)
{
    EXPECT_CALL(*AccountSA::OsAccountManager::GetInterface(), GetForegroundOsAccountLocalId(_))
        .WillOnce(Return(-1));
    auto &info = AuthEventDeviceInfo::GetInstance();
    info.Init();
    // 订阅时获取失败保持上次缓存值（初始为 -1）
    EXPECT_EQ(-1, info.GetUserId());
}

HWTEST_F(AuthEventDeviceInfoTest, InitUserIdNoMock001, TestSize.Level0)
{
    // 未设置 mock（instance_ 为空）时订阅取数失败，返回上次缓存值（-1）
    AuthEventDeviceInfo::GetInstance().Init();
    EXPECT_EQ(-1, AuthEventDeviceInfo::GetInstance().GetUserId());
}

HWTEST_F(AuthEventDeviceInfoTest, InitUserIdRefresh001, TestSize.Level0)
{
    EXPECT_CALL(*AccountSA::OsAccountManager::GetInterface(), GetForegroundOsAccountLocalId(_))
        .WillOnce(DoAll(SetArgReferee<0>(100), Return(ERR_OK)))
        .WillOnce(DoAll(SetArgReferee<0>(200), Return(ERR_OK)));
    auto &info = AuthEventDeviceInfo::GetInstance();
    // 首次订阅刷新
    info.Init();
    EXPECT_EQ(100, info.GetUserId());
    // 再次订阅重新刷新
    info.Init();
    EXPECT_EQ(200, info.GetUserId());
}

HWTEST_F(AuthEventDeviceInfoTest, InitUserIdFailKeepLast001, TestSize.Level0)
{
    EXPECT_CALL(*AccountSA::OsAccountManager::GetInterface(), GetForegroundOsAccountLocalId(_))
        .WillOnce(DoAll(SetArgReferee<0>(100), Return(ERR_OK)))
        .WillOnce(Return(-1));
    auto &info = AuthEventDeviceInfo::GetInstance();
    // 首次订阅成功缓存 100
    info.Init();
    EXPECT_EQ(100, info.GetUserId());
    // 再次订阅取数失败，沿用上次缓存值
    info.Init();
    EXPECT_EQ(100, info.GetUserId());
}

#ifndef SECURITY_GUARD_ENABLE_DEVICE_ID
HWTEST_F(AuthEventDeviceInfoTest, GetDeviceIdFeatureOff001, TestSize.Level0)
{
    // 未启用 device_id 特性时返回空串
    AuthEventDeviceInfo::GetInstance().Init();
    EXPECT_TRUE(AuthEventDeviceInfo::GetInstance().GetDeviceId().empty());
}
#endif
}

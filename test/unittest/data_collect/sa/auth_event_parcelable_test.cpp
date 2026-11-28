/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <gtest/gtest.h>
#include "parcel.h"
#include "auth_event.h"
#include "auth_event_info.h"
#include "auth_result.h"
#include "security_guard_define.h"

using namespace testing::ext;
using namespace OHOS::Security::SecurityGuard;

namespace {
class AuthEventParcelableTest : public testing::Test {
public:
    static void SetUpTestCase() {}
    static void TearDownTestCase() {}
    void SetUp() {}
    void TearDown() {}
};

HWTEST_F(AuthEventParcelableTest, AuthEventMarshalling001, TestSize.Level0)
{
    AuthEvent event(1001L, "{\"action\":\"block\"}", "{\"scene\":\"kernel\"}");
    OHOS::Parcel parcel {};
    ASSERT_TRUE(event.Marshalling(parcel));
    AuthEvent *result = AuthEvent::Unmarshalling(parcel);
    ASSERT_NE(nullptr, result);
    EXPECT_EQ(1001L, result->GetEventId());
    EXPECT_STREQ("{\"action\":\"block\"}", result->GetContent().c_str());
    EXPECT_STREQ("{\"scene\":\"kernel\"}", result->GetMetadata().c_str());
    EXPECT_EQ(static_cast<int32_t>(AuthEventStatus::NORMAL), result->GetStatus());
    delete result;
}

HWTEST_F(AuthEventParcelableTest, AuthEventMarshalling002, TestSize.Level0)
{
    AuthEvent event;
    OHOS::Parcel parcel {};
    ASSERT_TRUE(event.Marshalling(parcel));
    AuthEvent *result = AuthEvent::Unmarshalling(parcel);
    ASSERT_NE(nullptr, result);
    EXPECT_EQ(0L, result->GetEventId());
    EXPECT_TRUE(result->GetContent().empty());
    EXPECT_TRUE(result->GetMetadata().empty());
    EXPECT_EQ(static_cast<int32_t>(AuthEventStatus::NORMAL), result->GetStatus());
    delete result;
}

HWTEST_F(AuthEventParcelableTest, AuthEventMarshalling003, TestSize.Level0)
{
    AuthEvent event(1002L, "{\"action\":\"block\"}", "{\"scene\":\"kernel\"}");
    event.SetSeqnum(2002L);
    event.SetStatus(static_cast<int32_t>(AuthEventStatus::DEGRADED));
    OHOS::Parcel parcel {};
    ASSERT_TRUE(event.Marshalling(parcel));
    AuthEvent *result = AuthEvent::Unmarshalling(parcel);
    ASSERT_NE(nullptr, result);
    EXPECT_EQ(1002L, result->GetEventId());
    EXPECT_EQ(2002L, result->GetSeqnum());
    EXPECT_STREQ("{\"action\":\"block\"}", result->GetContent().c_str());
    EXPECT_STREQ("{\"scene\":\"kernel\"}", result->GetMetadata().c_str());
    EXPECT_EQ(static_cast<int32_t>(AuthEventStatus::DEGRADED), result->GetStatus());
    delete result;
}

HWTEST_F(AuthEventParcelableTest, AuthEventMarshalling004, TestSize.Level0)
{
    AuthEvent event(1003L, "{\"action\":\"block\"}", "{\"scene\":\"kernel\"}");
    event.SetStatus(static_cast<int32_t>(AuthEventStatus::DEGRADED));
    OHOS::Parcel parcel {};
    ASSERT_TRUE(event.Marshalling(parcel));
    int64_t eventId = 0;
    int64_t seqnum = 0;
    std::string content;
    std::string metadata;
    int32_t status = static_cast<int32_t>(AuthEventStatus::NORMAL);
    ASSERT_TRUE(parcel.ReadInt64(eventId));
    ASSERT_TRUE(parcel.ReadInt64(seqnum));
    ASSERT_TRUE(parcel.ReadString(content));
    ASSERT_TRUE(parcel.ReadString(metadata));
    ASSERT_TRUE(parcel.ReadInt32(status));
    EXPECT_EQ(1003L, eventId);
    EXPECT_EQ(0L, seqnum);
    EXPECT_STREQ("{\"action\":\"block\"}", content.c_str());
    EXPECT_STREQ("{\"scene\":\"kernel\"}", metadata.c_str());
    EXPECT_EQ(static_cast<int32_t>(AuthEventStatus::DEGRADED), status);
    EXPECT_FALSE(parcel.ReadInt32(status));
}

HWTEST_F(AuthEventParcelableTest, AuthEventUnmarshallingInvalid, TestSize.Level0)
{
    OHOS::Parcel parcel {};
    EXPECT_EQ(nullptr, AuthEvent::Unmarshalling(parcel));
}

// ============== AuthEventInfo size 上限校验（PR #547）==============

HWTEST_F(AuthEventParcelableTest, AuthEventInfoSizeWithinLimit001, TestSize.Level0)
{
    AuthEventInfo info(2001, "v1", "content");
    std::vector<AuthClientStatus> statuses;
    for (size_t i = 0; i < MAX_AUTH_CLIENT_SIZE; ++i) {
        statuses.emplace_back("client_" + std::to_string(i), false);
    }
    info.SetClientStatus(statuses);
    OHOS::Parcel parcel {};
    ASSERT_TRUE(info.Marshalling(parcel));
    AuthEventInfo *result = AuthEventInfo::Unmarshalling(parcel);
    ASSERT_NE(nullptr, result);
    EXPECT_EQ(MAX_AUTH_CLIENT_SIZE, result->GetClientStatus().size());
    delete result;
}

HWTEST_F(AuthEventParcelableTest, AuthEventInfoSizeExceedLimit001, TestSize.Level0)
{
    AuthEventInfo info(2002, "v1", "content");
    std::vector<AuthClientStatus> statuses;
    for (size_t i = 0; i < MAX_AUTH_CLIENT_SIZE + 1; ++i) {
        statuses.emplace_back("client_" + std::to_string(i), false);
    }
    info.SetClientStatus(statuses);
    OHOS::Parcel parcel {};
    ASSERT_TRUE(info.Marshalling(parcel));
    // size > MAX_AUTH_CLIENT_SIZE → Unmarshalling 返回 nullptr
    EXPECT_EQ(nullptr, AuthEventInfo::Unmarshalling(parcel));
}

HWTEST_F(AuthEventParcelableTest, AuthEventInfoSizeNegative001, TestSize.Level0)
{
    // 构造负 size 的 Parcel（模拟恶意输入）
    OHOS::Parcel parcel {};
    parcel.WriteInt64(2003);      // eventId
    parcel.WriteString("v1");     // version
    parcel.WriteString("content"); // content
    parcel.WriteInt32(-1);        // clientStatus size = -1
    EXPECT_EQ(nullptr, AuthEventInfo::Unmarshalling(parcel));
}

// ============== AuthResult size 上限校验（PR #547）==============
// auth_result.cpp 仅在 security_guard_auth_event_enable=true 时编译

#ifdef SECURITY_GUARD_AUTH_EVENT_ENABLE
HWTEST_F(AuthEventParcelableTest, AuthResultSizeWithinLimit001, TestSize.Level0)
{
    std::vector<ClientAuthResult> results;
    for (size_t i = 0; i < MAX_AUTH_CLIENT_SIZE; ++i) {
        results.emplace_back("client_" + std::to_string(i), AuthStrategy::ALLOW);
    }
    AuthResult result(AuthStrategy::ALLOW, results);
    OHOS::Parcel parcel {};
    ASSERT_TRUE(result.Marshalling(parcel));
    AuthResult *out = AuthResult::Unmarshalling(parcel);
    ASSERT_NE(nullptr, out);
    EXPECT_EQ(MAX_AUTH_CLIENT_SIZE, out->GetClientAuthResult().size());
    delete out;
}

HWTEST_F(AuthEventParcelableTest, AuthResultSizeExceedLimit001, TestSize.Level0)
{
    std::vector<ClientAuthResult> results;
    for (size_t i = 0; i < MAX_AUTH_CLIENT_SIZE + 1; ++i) {
        results.emplace_back("client_" + std::to_string(i), AuthStrategy::ALLOW);
    }
    AuthResult result(AuthStrategy::DENY, results);
    OHOS::Parcel parcel {};
    ASSERT_TRUE(result.Marshalling(parcel));
    // size > MAX_AUTH_CLIENT_SIZE → Unmarshalling 返回 nullptr
    EXPECT_EQ(nullptr, AuthResult::Unmarshalling(parcel));
}

HWTEST_F(AuthEventParcelableTest, AuthResultSizeNegative001, TestSize.Level0)
{
    OHOS::Parcel parcel {};
    parcel.WriteInt32(static_cast<int32_t>(AuthStrategy::ALLOW)); // mergedAuthStrategy
    parcel.WriteInt32(-1);        // clientAuthResults size = -1
    EXPECT_EQ(nullptr, AuthResult::Unmarshalling(parcel));
}
#endif // SECURITY_GUARD_AUTH_EVENT_ENABLE
}

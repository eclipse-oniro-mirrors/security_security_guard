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

#ifndef TEST_FUZZTEST_MOCK_FFRT_FFRT_INNER_H
#define TEST_FUZZTEST_MOCK_FFRT_FFRT_INNER_H

#include "ffrt.h"
#include <future>
#include <atomic>

namespace ffrt {
    using future_status = std::future_status;

    // 测试可控的 promise/future: 通过 ForceFutureTimeout 全局开关
    // 让 wait_for 强制返回 timeout, 模拟 AUTH_RESULT_TIMEOUT_MS 超时分支
    inline std::atomic<bool> g_forceFutureTimeout{false};

    template<typename R>
    class promise : public std::promise<R> {
    public:
        promise() = default;
        promise(promise&&) noexcept = default;
        promise& operator=(promise&&) noexcept = default;
    };

    template<typename R>
    class future : public std::future<R> {
    public:
        future() = default;
        future(future&&) noexcept = default;
        future& operator=(future&&) noexcept = default;
        future(std::future<R>&& other) noexcept : std::future<R>(std::move(other)) {}

        // 测试可控的 wait_for: g_forceFutureTimeout=true 时强制返回 timeout
        template<typename Rep, typename Period>
        future_status wait_for(const std::chrono::duration<Rep, Period>& waitTime) const noexcept
        {
            if (g_forceFutureTimeout.load(std::memory_order_acquire)) {
                return future_status::timeout;
            }
            auto status = std::future<R>::wait_for(waitTime);
            return static_cast<future_status>(status);
        }
    };
}

#endif  // TEST_FUZZTEST_MOCK_FFRT_FFRT_INNER_H

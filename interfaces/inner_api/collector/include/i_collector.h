/*
 * Copyright (c) 2023 Huawei Device Co., Ltd.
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

#ifndef SECURITY_COLLECTOR_NOTIFIER_H
#define SECURITY_COLLECTOR_NOTIFIER_H

#include <cstdint>
#include <unordered_map>

#include "i_collector_fwk.h"
#include "security_event.h"
#include "security_event_ruler.h"

namespace OHOS::Security::SecurityCollector {
class ICollector {
public:
    virtual int Start(std::shared_ptr<ICollectorFwk> api) = 0;
    virtual int Stop() = 0;
    virtual int Subscribe(std::shared_ptr<ICollectorFwk> api, int64_t eventId);
    virtual int Unsubscribe(int64_t eventId);
    virtual int Query(const SecurityEventRuler &ruler, std::vector<SecurityEvent> &events);
    virtual int BatchQuery(const std::vector<SecurityEventRuler> &rulers,
        std::vector<SecurityEvent> &events, std::vector<int64_t> &failedEventIds);
    virtual int IsStartWithSub();
    // 采集器收包统计拉取（拉模式）：返回自上次拉取以来的 eventId 收包增量并清零。
    // 默认空实现保证未接入统计的采集器零成本兼容；FetchAndReset 语义要求同一实例每窗口至多调用一次，
    // 宿主按 ICollector 实例指针去重，实现方须保证 GetCollector 工厂返回稳定实例，否则统计将静默丢失
    virtual std::unordered_map<int64_t, uint64_t> CollectStats() { return {}; }
};
} // namespace OHOS::Security::SecurityCollector
#endif // SECURITY_COLLECTOR_NOTIFIER_H
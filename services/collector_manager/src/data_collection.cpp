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

#include "data_collection.h"
#include <cinttypes>
#include <set>
#include "json_cfg.h"
#include "file_ex.h"
#include "security_collector_log.h"
#include "collector_cfg_marshalling.h"
#include "i_collector.h"
#include "event_define.h"

namespace OHOS::Security::SecurityCollector {
namespace {
    std::string configPathPre = "/system/etc/";
    const std::string &SA_CONFIG_PATH = configPathPre + SECURITY_GUARD_COLLECTOR_CFG_SOURCE;
}

DataCollection &DataCollection::GetInstance()
{
    static DataCollection instance;
    return instance;
}

bool DataCollection::StartCollectors(const std::vector<int64_t>& eventIds, std::shared_ptr<ICollectorFwk> api)
{
    LOGI("StartCollectors start");
    if (eventIds.empty() || !api) {
        LOGE("Invalid input parameter");
        return false;
    }
    // opMutex_ 串行化整个操作；dlopen/采集器代码在锁外执行
    std::lock_guard<ffrt::mutex> opLock(opMutex_);
    std::vector<int64_t> loadedEventIds_;
    for (int64_t eventId : eventIds) {
        LOGI("StartCollectors eventId is 0x%{public}" PRIx64, eventId);
        if (IsCollectorStarted(eventId)) {
            LOGI("Collector already started, eventId is 0x%{public}" PRIx64, eventId);
            continue;
        }
        std::string collectorPath;
        int ret = GetCollectorPath(eventId, collectorPath);
        if (ret != SUCCESS) {
            LOGE("GetCollectorPath failed, eventId is 0x%{public}" PRIx64, eventId);
            StopCollectorsLocked(loadedEventIds_);
            return false;
        }
        ret = LoadCollector(eventId, collectorPath, api);
        if (ret != SUCCESS) {
            LOGE("Load collector failed, eventId is 0x%{public}" PRIx64, eventId);
            StopCollectorsLocked(loadedEventIds_);
            return false;
        }
        loadedEventIds_.push_back(eventId);
    }
    LOGD("StartCollectors finish");
    return true;
}

bool DataCollection::IsCollectorStarted(int64_t eventId)
{
    // 调用方需持有 opMutex_（测试/fuzz 等单线程场景除外）
    return eventIdToLoaderMap_.find(eventId) != eventIdToLoaderMap_.end();
}

ICollector* DataCollection::GetCollector(int64_t eventId)
{
    // 调用方需持有 opMutex_
    auto loader = eventIdToLoaderMap_.find(eventId);
    if (loader == eventIdToLoaderMap_.end()) {
        return nullptr;
    }
    return loader->second.CallGetCollector();
}

void DataCollection::IncrementSubscribeCount(int64_t eventId)
{
    // 调用方需持有 opMutex_
    auto count = eventIdToSubscribeCount_.find(eventId);
    if (count == eventIdToSubscribeCount_.end()) {
        eventIdToSubscribeCount_.emplace(eventId, 1);
    } else {
        count->second += 1;
    }
}

bool DataCollection::DecrementSubscribeCount(int64_t eventId)
{
    // 调用方需持有 opMutex_；返回 true 表示仍有其他订阅者，采集器应保持运行
    auto count = eventIdToSubscribeCount_.find(eventId);
    if (count == eventIdToSubscribeCount_.end()) {
        return false;
    }
    uint32_t curCount = count->second - 1;
    if (curCount > 0) {
        count->second = curCount;
        return true;
    }
    eventIdToSubscribeCount_.erase(eventId);
    return false;
}

void DataCollection::RebindStickyCollector(int64_t eventId, std::shared_ptr<ICollectorFwk> api)
{
    ICollector* collector = GetCollector(eventId);
    if (collector == nullptr) {
        LOGE("SubscribeCollectorsByIsSticky CallGetCollector error");
        return;
    }
    int result = collector->IsStartWithSub() ? collector->Subscribe(api, eventId) : collector->Start(api);
    if (result != 0) {
        LOGE("SubscribeCollectorsByIsSticky Failed to start collector");
    }
}

bool DataCollection::StopCollectorsLocked(const std::vector<int64_t>& eventIds)
{
    LOGI("StopCollectors start");
    if (eventIds.empty()) {
        LOGW("The eventId list is empty");
        return true;
    }
    // 第一阶段：收集需要停止的事件（opMutex_ 已串行化）
    std::vector<int64_t> toStop;
    for (int64_t eventId : eventIds) {
        LOGI("StopCollectors eventId is 0x%{public}" PRIx64, eventId);
        if (eventIdToLoaderMap_.find(eventId) == eventIdToLoaderMap_.end()) {
            LOGI("Collector not found, eventId is 0x%{public}" PRIx64, eventId);
            continue;
        }
        toStop.push_back(eventId);
    }
    // 第二阶段：锁外执行采集器 Stop（opMutex_ 已保证无并发启停，句柄在事件簿记中保持存活）
    bool ret = true;
    for (int64_t eventId : toStop) {
        ICollector* collector = GetCollector(eventId);
        if (collector == nullptr) {
            LOGE("CallGetCollector error");
            ret = false;
            continue;
        }
        int result = collector->IsStartWithSub() ? collector->Unsubscribe(eventId) : collector->Stop();
        if (result != 0) {
            LOGE("Failed to stop collector, eventId is 0x%{public}" PRIx64, eventId);
            ret = false;
        }
        LOGI("Stop collector");
        eventIdToLoaderMap_.erase(eventId);
    }
    LOGI("StopCollectors finish");
    return ret;
}

bool DataCollection::StopCollectors(const std::vector<int64_t>& eventIds)
{
    std::lock_guard<ffrt::mutex> opLock(opMutex_);
    return StopCollectorsLocked(eventIds);
}

int DataCollection::SubscribeCollectors(const std::vector<int64_t>& eventIds, std::shared_ptr<ICollectorFwk> api)
{
    LOGI("SubscribeCollectors start");
    if (eventIds.empty() || !api) {
        LOGE("Invalid input parameter");
        return BAD_PARAM;
    }
    // opMutex_ 串行化整个操作；dlopen/采集器代码在锁外执行
    std::lock_guard<ffrt::mutex> opLock(opMutex_);
    std::vector<int64_t> loadedEventIds_;
    for (int64_t eventId : eventIds) {
        LOGI("SubscribeCollectors eventId is 0x%{public}" PRIx64, eventId);
        IncrementSubscribeCount(eventId);
        if (IsCollectorStarted(eventId)) {
            LOGI("Collector already started, eventId is 0x%{public}" PRIx64, eventId);
            continue;
        }
        std::string collectorPath;
        int ret = GetCollectorPath(eventId, collectorPath);
        if (ret != SUCCESS) {
            LOGE("GetCollectorPath failed, eventId is 0x%{public}" PRIx64, eventId);
            (void)UnsubscribeCollectorsLocked(loadedEventIds_);
            return ret;
        }
        ret = LoadCollector(eventId, collectorPath, api);
        if (ret != SUCCESS) {
            LOGE("Load collector failed, eventId is 0x%{public}" PRIx64, eventId);
            (void)UnsubscribeCollectorsLocked(loadedEventIds_);
            return ret;
        }
        loadedEventIds_.push_back(eventId);
    }
    LOGI("SubscribeCollectors finish");
    return SUCCESS;
}

int DataCollection::SubscribeCollectorsBySticky(const std::vector<int64_t>& eventIds,
    std::shared_ptr<ICollectorFwk> api)
{
    LOGI("SubscribeCollectorsByIsSticky start");
    if (eventIds.empty() || !api) {
        LOGE("Invalid input parameter");
        return BAD_PARAM;
    }
    std::lock_guard<ffrt::mutex> opLock(opMutex_);
    std::vector<int64_t> loadedEventIds_;
    for (int64_t eventId : eventIds) {
        LOGI("SubscribeCollectorsByIsSticky eventId is 0x%{public}" PRIx64, eventId);
        IncrementSubscribeCount(eventId);
        if (IsCollectorStarted(eventId)) {
            LOGI("SubscribeCollectorsByIsSticky already started, eventId is 0x%{public}" PRIx64, eventId);
            // 已启动：仅把新监听器绑定到已运行的采集器（锁外执行采集器代码）
            RebindStickyCollector(eventId, api);
            continue;
        }
        std::string collectorPath;
        int ret = GetCollectorPath(eventId, collectorPath);
        if (ret != SUCCESS) {
            LOGE("SubscribeCollectorsByIsSticky GetCollectorPath failed, eventId is 0x%{public}" PRIx64, eventId);
            (void)UnsubscribeCollectorsLocked(loadedEventIds_);
            return ret;
        }
        ret = LoadCollector(eventId, collectorPath, api);
        if (ret != SUCCESS) {
            LOGE("SubscribeCollectorsByIsSticky Load collector failed, eventId is 0x%{public}" PRIx64, eventId);
            (void)UnsubscribeCollectorsLocked(loadedEventIds_);
            return ret;
        }
        loadedEventIds_.push_back(eventId);
    }
    LOGI("SubscribeCollectors finish");
    return SUCCESS;
}

int DataCollection::UnsubscribeCollectorsLocked(const std::vector<int64_t> &eventIds)
{
    LOGI("UnsubscribeCollectors start");
    if (eventIds.empty()) {
        LOGW("The eventId list is empty");
        return SUCCESS;
    }
    // 第一阶段：更新引用计数并收集真正需要停止的事件（opMutex_ 已串行化）
    std::vector<int64_t> toStop;
    for (int64_t eventId : eventIds) {
        LOGI("UnsubscribeCollectors eventId is 0x%{public}" PRIx64, eventId);
        if (eventIdToLoaderMap_.find(eventId) == eventIdToLoaderMap_.end()) {
            LOGI("Collector not found, eventId is 0x%{public}" PRIx64, eventId);
            continue;
        }
        if (DecrementSubscribeCount(eventId)) {
            continue;
        }
        toStop.push_back(eventId);
    }
    // 第二阶段：锁外执行采集器 Stop/Unsubscribe（opMutex_ 已保证无并发启停）
    int ret = SUCCESS;
    for (int64_t eventId : toStop) {
        ICollector* collector = GetCollector(eventId);
        if (collector == nullptr) {
            LOGE("CallGetCollector error");
            ret = FAILED;
            continue;
        }
        int result = collector->IsStartWithSub() ? collector->Unsubscribe(eventId) : collector->Stop();
        if (result != 0) {
            LOGE("Failed to Unsubscribe collector, eventId is 0x%{public}" PRIx64, eventId);
            ret = result;
        }
        LOGI("Unsubscribe collector");
        eventIdToLoaderMap_.erase(eventId);
    }
    LOGI("UnsubscribeCollectors finish");
    return ret;
}

int DataCollection::UnsubscribeCollectors(const std::vector<int64_t> &eventIds)
{
    std::lock_guard<ffrt::mutex> opLock(opMutex_);
    return UnsubscribeCollectorsLocked(eventIds);
}

void DataCollection::CloseLib()
{
    // 与启停/查询操作串行，避免在采集器代码执行期间 dlclose 卸载其 .so
    std::lock_guard<ffrt::mutex> opLock(opMutex_);
    std::lock_guard<ffrt::mutex> lock(closeLibmutex_);
    for (auto &it : needCloseLibMap_) {
        it.second.UnLoadLib();
    }
    needCloseLibMap_.clear();
}

int DataCollection::LoadCollector(int64_t eventId, std::string path, std::shared_ptr<ICollectorFwk> api)
{
    LOGD("Start LoadCollector");
    LibLoader loader(path);
    ErrorCode ret = loader.LoadLib();
    if (ret != SUCCESS) {
        LOGE("LoadLib error, ret=%{public}d, path : %{private}s", ret, path.c_str());
        return FAILED;
    }
    {
        std::lock_guard<ffrt::mutex> lock(closeLibmutex_);
        needCloseLibMap_.emplace(eventId, loader);
    }
    ICollector* collector = loader.CallGetCollector();
    if (collector == nullptr) {
        LOGE("CallGetCollector error");
        return FAILED;
    }
    int result = collector->IsStartWithSub() ? collector->Subscribe(api, eventId) : collector->Start(api);
    if (result != 0) {
        LOGE("Failed to start collector");
        return result;
    }
    // 调用方持有 opMutex_，落账无需额外加锁
    eventIdToLoaderMap_.emplace(eventId, loader);
    LOGD("End LoadCollector");
    return SUCCESS;
}

ErrorCode DataCollection::GetCollectorPath(int64_t eventId, std::string& path)
{
    LOGD("Start GetCollectorPath, eventid is 0x%{public}" PRIx64, eventId);
    std::ifstream stream(SA_CONFIG_PATH, std::ios::in);
    if (!stream.is_open()) {
        LOGE("Stream error, %{public}s", strerror(errno));
        return STREAM_ERROR;
    }
    ErrorCode ret = CheckFileStream(stream);
    if (ret != SUCCESS) {
        LOGE("check file stream error, ret=%{public}d", ret);
        stream.close();
        return ret;
    }
    nlohmann::json json = nlohmann::json::parse(stream, nullptr, false);
    stream.close();

    if (json.is_discarded()) {
        LOGE("json is discarded");
        return JSON_ERR;
    }

    std::vector<ModuleCfgSt> moduleCfgs;
    if (!SecurityGuard::JsonCfg::Unmarshal<ModuleCfgSt>(moduleCfgs, json, MODULES)) {
        LOGE("Unmarshal moduleCfgs error");
        return JSON_ERR;
    }

    auto it = std::find_if(moduleCfgs.begin(), moduleCfgs.end(),
        [eventId] (const ModuleCfgSt &module) {
            auto ifIt = std::find(module.eventId.begin(), module.eventId.end(), eventId);
            if (ifIt != module.eventId.end()) {
                return true;
            } else {
                return false;
            }
        });
    if (it != moduleCfgs.end()) {
        path = it->modulePath + it->moduleName;
        return SUCCESS;
    }

    LOGE("The eventId does not exist");
    return FAILED;
}

ErrorCode DataCollection::GetCollectorType(int64_t eventId, int32_t& collectorType)
{
    LOGI("Start GetCollectorType");
    std::ifstream stream(SA_CONFIG_PATH, std::ios::in);
    if (!stream.is_open()) {
        LOGE("Stream error, %{public}s", strerror(errno));
        return STREAM_ERROR;
    }

    ErrorCode ret = CheckFileStream(stream);
    if (ret != SUCCESS) {
        LOGE("check file stream error, ret=%{public}d", ret);
        stream.close();
        return ret;
    }

    nlohmann::json json = nlohmann::json::parse(stream, nullptr, false);
    stream.close();

    if (json.is_discarded()) {
        LOGE("json is discarded");
        return JSON_ERR;
    }

    std::vector<ModuleCfgSt> moduleCfgs;
    if (!SecurityGuard::JsonCfg::Unmarshal<ModuleCfgSt>(moduleCfgs, json, MODULES)) {
        LOGE("Unmarshal moduleCfgs error");
        return JSON_ERR;
    }

    auto it = std::find_if(moduleCfgs.begin(), moduleCfgs.end(),
        [eventId] (const ModuleCfgSt &module) {
            auto ifIt = std::find(module.eventId.begin(), module.eventId.end(), eventId);
            if (ifIt != module.eventId.end()) {
                return true;
            } else {
                return false;
            }
        });
    if (it != moduleCfgs.end()) {
        collectorType = it->collectorType;
        LOGI("get event 0x%{public}" PRIx64 "collector type is %{public}d.", eventId, collectorType);
        return SUCCESS;
    }

    LOGE("The eventId does not exist");
    return FAILED;
}

ErrorCode DataCollection::CheckFileStream(std::ifstream &stream)
{
    if (!stream.is_open()) {
        LOGE("stream open error, %{public}s", strerror(errno));
        return STREAM_ERROR;
    }

    stream.seekg(0, std::ios::end);
    std::ios::pos_type len = stream.tellg();
    if (len == 0) {
        LOGE("stream is empty");
        return STREAM_ERROR;
    }
    stream.seekg(0, std::ios::beg);
    return SUCCESS;
}

ErrorCode DataCollection::LoadCollector(std::string path, const SecurityEventRuler &ruler,
    std::vector<SecurityEvent> &events)
{
    LOGD("Start LoadCollector");
    LibLoader loader(path);
    ErrorCode ret = loader.LoadLib();
    if (ret != SUCCESS) {
        LOGE("LoadLib error, ret=%{public}d", ret);
        return FAILED;
    }
    {
        std::lock_guard<ffrt::mutex> lock(closeLibmutex_);
        needCloseLibMap_.emplace(ruler.GetEventId(), loader);
    }
    ICollector* collector = loader.CallGetCollector();
    if (collector == nullptr) {
        LOGE("CallGetCollector error");
        return FAILED;
    }
    int result = collector->Query(ruler, events);
    if (result != 0) {
        LOGD("Failed to start collector");
        return FAILED;
    }
    LOGD("End LoadCollector");
    return SUCCESS;
}

int32_t DataCollection::QuerySecurityEvent(const std::vector<SecurityEventRuler> &rulers,
    std::vector<SecurityEvent> &events)
{
    LOGD("QuerySecurityEvent start");
    if (rulers.empty()) {
        LOGE("Invalid input parameter");
        return FAILED;
    }
    // opMutex_ 串行化整个操作；采集器查询代码在锁内执行，与 CloseLib 的 dlclose 互斥
    std::lock_guard<ffrt::mutex> opLock(opMutex_);
    for (const auto &ruler : rulers) {
        LOGD("QuerySecurityEvent eventId is 0x%{public}" PRIx64, ruler.GetEventId());
        std::string collectorPath;
        ErrorCode ret = GetCollectorPath(ruler.GetEventId(), collectorPath);
        if (ret != SUCCESS) {
            LOGD("GetCollectorPath failed, eventId is 0x%{public}" PRIx64, ruler.GetEventId());
            return FAILED;
        }
        ret = LoadCollector(collectorPath, ruler, events);
        if (ret != SUCCESS) {
            LOGD("Load collector failed, eventId is 0x%{public}" PRIx64, ruler.GetEventId());
            return FAILED;
        }
    }
    LOGD("QueryCollectors finish");
    return SUCCESS;
}

int32_t DataCollection::QuerySecurityEventBatch(const std::vector<SecurityEventRuler> &rulers,
    std::vector<SecurityEvent> &events, std::vector<int64_t> &failedEventIds)
{
    LOGD("QuerySecurityEventBatch start");
    if (rulers.empty()) {
        LOGE("Invalid input parameter");
        return FAILED;
    }
    // opMutex_ 串行化整个操作；采集器批量查询代码在锁内执行，与 CloseLib 的 dlclose 互斥
    std::lock_guard<ffrt::mutex> opLock(opMutex_);
    // 按so路径对rulers分组
    std::unordered_map<std::string, std::vector<SecurityEventRuler>> soPathToRulers;
    for (const auto &ruler : rulers) {
        std::string collectorPath;
        ErrorCode ret = GetCollectorPath(ruler.GetEventId(), collectorPath);
        if (ret != SUCCESS) {
            LOGE("GetCollectorPath failed, eventId is 0x%{public}" PRIx64, ruler.GetEventId());
            failedEventIds.push_back(ruler.GetEventId());
            continue;
        }
        soPathToRulers[collectorPath].push_back(ruler);
    }
    // 按分组批量查询
    for (const auto &[soPath, groupedRulers] : soPathToRulers) {
        if (LoadAndQueryBySoPath(soPath, groupedRulers, events, failedEventIds) != SUCCESS) {
            LOGE("LoadAndQueryBySoPath failed, soPath=%{private}s", soPath.c_str());
        }
    }
    LOGD("QuerySecurityEventBatch finish, failedCount=%{public}zu", failedEventIds.size());
    return SUCCESS;
}

std::unordered_map<int64_t, uint64_t> DataCollection::QueryCollectorsStats()
{
    LOGD("QueryCollectorsStats start");
    // opMutex_ 串行化遍历与采集器代码执行，防止统计拉取与 CloseLib 的 dlclose 竞态
    std::lock_guard<ffrt::mutex> opLock(opMutex_);
    std::vector<ICollector *> collectors;
    for (auto &it : eventIdToLoaderMap_) {
        ICollector *collector = it.second.CallGetCollector();
        if (collector != nullptr) {
            collectors.push_back(collector);
        }
    }
    auto stats = MergeCollectorsStats(collectors);
    LOGD("QueryCollectorsStats finish, eventCount=%{public}zu", stats.size());
    return stats;
}

std::unordered_map<int64_t, uint64_t> DataCollection::MergeCollectorsStats(std::vector<ICollector *> collectors)
{
    std::unordered_map<int64_t, uint64_t> stats;
    std::set<ICollector *> called;
    for (ICollector *collector : collectors) {
        if (collector == nullptr || called.count(collector) != 0) {
            continue;
        }
        called.insert(collector);
        for (const auto &[eventId, count] : collector->CollectStats()) {
            stats[eventId] += count;
        }
    }
    return stats;
}

int DataCollection::LoadAndQueryBySoPath(const std::string &soPath, const std::vector<SecurityEventRuler> &rulers,
    std::vector<SecurityEvent> &events, std::vector<int64_t> &failedEventIds)
{
    LOGD("Start LoadAndQueryBySoPath, soPath=%{private}s, rulerCount=%{public}zu", soPath.c_str(), rulers.size());
    LibLoader loader(soPath);
    ErrorCode ret = loader.LoadLib();
    if (ret != SUCCESS) {
        LOGE("LoadLib error, ret=%{public}d, path=%{private}s", ret, soPath.c_str());
        return FAILED;
    }
    {
        std::lock_guard<ffrt::mutex> lock(closeLibmutex_);
        for (const auto &ruler : rulers) {
            needCloseLibMap_.emplace(ruler.GetEventId(), loader);
        }
    }
    ICollector* collector = loader.CallGetCollector();
    if (collector == nullptr) {
        LOGE("CallGetCollector error");
        for (const auto &ruler : rulers) {
            failedEventIds.push_back(ruler.GetEventId());
        }
        return FAILED;
    }
    int result = collector->BatchQuery(rulers, events, failedEventIds);
    if (result != 0) {
        LOGE("BatchQuery failed, result=%{public}d", result);
        return result;
    }
    LOGD("End LoadAndQueryBySoPath");
    return SUCCESS;
}
}
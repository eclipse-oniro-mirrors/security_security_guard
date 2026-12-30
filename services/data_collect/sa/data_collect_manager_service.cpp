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

#include "data_collect_manager_service.h"
#include <cstdio>
#include <thread>
#include <vector>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <cinttypes>
#include <fstream>
#include <unistd.h>
#include <unordered_set>
#include "accesstoken_kit.h"
#include "tokenid_kit.h"
#include "ipc_skeleton.h"
#include "string_ex.h"
#include "directory_ex.h"
#include "file_ex.h"
#include "nlohmann/json.hpp"
#include "acquire_data_subscribe_manager.h"
#include "bigdata.h"
#ifdef SECURITY_GUARD_AUTH_EVENT_ENABLE
#include "auth_coordinator.h"
#include "auth_event_device_info.h"
#include "auth_event_subscribe_manager.h"
#endif
#include "collector_manager.h"
#include "config_data_manager.h"
#include "data_collect_manager_callback_proxy.h"
#include "data_collect_manager.h"
#include "data_format.h"
#include "sg_collect_client.h"
#include "security_collector_subscriber.h"
#include "security_collector_run_manager.h"
#include "database_manager.h"
#include "data_collection.h"
#include "security_guard_define.h"
#include "security_guard_log.h"
#include "security_guard_utils.h"
#include "system_ability_definition.h"
#include "ffrt.h"
#include "ffrt_inner.h"
#include "risk_event_rdb_helper.h"
#include "model_manager.h"
#include "config_define.h"
#include "data_statistics.h"
#include "fdsan_fd.h"
#include "store_define.h"
#ifdef HICOLLIE_ENABLE
#include "xcollie/xcollie_define.h"
#endif
#include "xcollie_utils.h"
#ifdef SECURITY_GUARD_TRIM_MODEL_ANALYSIS
#include "event_group_config.h"
#endif

namespace OHOS::Security::SecurityGuard {
namespace {
    constexpr int32_t TWO_ARGS = 2;
    constexpr int32_t TIMEOUT_REPLY = 10000;
    const std::string REPORT_PERMISSION = "ohos.permission.securityguard.REPORT_SECURITY_INFO";
    const std::string REPORT_PERMISSION_NEW = "ohos.permission.REPORT_SECURITY_EVENT";
    const std::string REQUEST_PERMISSION = "ohos.permission.securityguard.REQUEST_SECURITY_EVENT_INFO";
    const std::string MANAGE_CONFIG_PERMISSION = "ohos.permission.MANAGE_SECURITY_GUARD_CONFIG";
    const std::string QUERY_SECURITY_EVENT_PERMISSION = "ohos.permission.QUERY_SECURITY_EVENT";
    const std::string QUERY_AUDIT_EVENT_PERMISSION = "ohos.permission.QUERY_AUDIT_EVENT";
    constexpr int32_t CFG_FILE_MAX_SIZE = 1 * 1024 * 1024;
    constexpr int32_t CFG_FILE_BUFF_SIZE = 1 * 1024 * 1024 + 1;
    const std::unordered_map<std::string, std::set<std::string>> g_apiPermissionsMap {
        {"RequestDataSubmit", {REPORT_PERMISSION, REPORT_PERMISSION_NEW}},
        {"QuerySecurityEvent", {REQUEST_PERMISSION, QUERY_SECURITY_EVENT_PERMISSION}},
        {"CollectorStart", {REQUEST_PERMISSION, QUERY_SECURITY_EVENT_PERMISSION}},
        {"CollectorStop", {REQUEST_PERMISSION, QUERY_SECURITY_EVENT_PERMISSION}},
        {"Subscribe", {REQUEST_PERMISSION, QUERY_SECURITY_EVENT_PERMISSION}},
        {"UnSubscribe", {REQUEST_PERMISSION, QUERY_SECURITY_EVENT_PERMISSION}},
        {"ConfigUpdate", {MANAGE_CONFIG_PERMISSION}},
        {"QuerySecurityEventConfig", {MANAGE_CONFIG_PERMISSION}},
        {"AddFilter", {QUERY_SECURITY_EVENT_PERMISSION}},
        {"RemoveFilter", {QUERY_SECURITY_EVENT_PERMISSION}},
        {"QuerySecurityEventById", {QUERY_AUDIT_EVENT_PERMISSION}}
    };
    ffrt::mutex g_configCacheMutex;
    std::unordered_set<std::string> g_configCacheFilesSet;
    constexpr uint32_t FINISH = 0;
    constexpr uint32_t CONTINUE = 1;
    constexpr size_t MAX_DISTRIBUTE_LENS = 100;
    std::string TRUST_LIST_FILE_PATH_PRE = "/system/etc/";
    const std::string TRUST_LIST_FILE_PATH = TRUST_LIST_FILE_PATH_PRE + SECURITY_GUARD_CONFIG_UPDATE_TRUST_LIST_SOURCE;
    constexpr int32_t TOKEN_BUCKET_MAX_SIZE = 60000;
    constexpr int32_t TOKEN_BUCKET_STEP_SIZE = 100;
    constexpr int32_t TOKEN_BUCKET_INTERVAL_TIME = 1000;
    ffrt::thread g_tokenBucketThread {};
    #ifdef HICOLLIE_ENABLE
       constexpr uint32_t XCOLLIE_FLAG = HiviewDFX::XCOLLIE_FLAG_LOG | HiviewDFX::XCOLLIE_FLAG_RECOVERY;
    #else
       constexpr uint32_t XCOLLIE_FLAG = 0;
    #endif
}

REGISTER_SYSTEM_ABILITY_BY_ID(DataCollectManagerService, DATA_COLLECT_MANAGER_SA_ID, true);

DataCollectManagerService::DataCollectManagerService(int32_t saId, bool runOnCreate)
    : SystemAbility(saId, runOnCreate)
{
    SGLOGW("%{public}s", __func__);
}

typedef bool (*InitAllConfigFunc)();
typedef bool (*UpdateConfigFunc)(const std::string &);

void DataCollectManagerService::OnStart()
{
    SGLOGI("%{public}s", __func__);
    DatabaseManager::GetInstance().Init(); // Make sure the database is ready

    void *handle = dlopen("libsg_config_manager.z.so", RTLD_LAZY);
    if (handle == nullptr) {
        SGLOGE("dlopen error: %{public}s", dlerror());
    } else {
        auto func = (InitAllConfigFunc)dlsym(handle, "InitAllConfig");
        if (func != nullptr) {
            SGLOGI("begin init all config");
            if (!func()) {
                SGLOGE("init all config failed");
            }
        } else {
            SGLOGE("dlsym error: %{public}s", dlerror());
        }
        dlclose(handle);
    }
    AcquireDataSubscribeManager::GetInstance().InitEventQueue();
    AcquireDataSubscribeManager::GetInstance().SubscriberEventOnSgStart();
    if (!Publish(this)) {
        SGLOGE("Publish error");
        return;
    }
    AcquireDataSubscribeManager::GetInstance().StartClearEventCache();
    auto tokenBucketTask = [this]() {
        while (!isStopTokenBucketTask_.load()) {
            if (tokenBucket_.load() < TOKEN_BUCKET_MAX_SIZE) {
                tokenBucket_.fetch_add(TOKEN_BUCKET_STEP_SIZE);
            }
            ffrt::this_task::sleep_for(std::chrono::milliseconds(TOKEN_BUCKET_INTERVAL_TIME));
        }
    };
    g_tokenBucketThread = ffrt::thread(tokenBucketTask);
}

void DataCollectManagerService::OnStop()
{
    SecurityCollector::DataCollection::GetInstance().CloseLib();
    isStopTokenBucketTask_.store(true);
    if (g_tokenBucketThread.joinable()) {
        g_tokenBucketThread.join();
    }
    AcquireDataSubscribeManager::GetInstance().StopClearEventCache();
    AcquireDataSubscribeManager::GetInstance().DeInitDeviceId();
    AcquireDataSubscribeManager::GetInstance().DeInitEventQueue();
    AcquireDataSubscribeManager::GetInstance().StopTokenBucketTask();
#ifdef SECURITY_GUARD_AUTH_EVENT_ENABLE
    AuthEventDeviceInfo::GetInstance().DeInit();
#endif
}

int DataCollectManagerService::Dump(int fd, const std::vector<std::u16string>& args)
{
    SGLOGI("DataCollectManagerService Dump");
    if (fd < 0) {
        return BAD_PARAM;
    }

    std::string arg0 = ((args.size() == 0) ? "" : Str16ToStr8(args.at(0)));
    if (arg0.compare("-h") == 0) {
        dprintf(fd, "Usage:\n");
        dprintf(fd, "       -h: command help\n");
        dprintf(fd, "       -i <EVENT_ID>: dump special eventId\n");
    } else if (arg0.compare("-i") == 0) {
        if (args.size() < TWO_ARGS) {
            return BAD_PARAM;
        }

        int64_t eventId;
        bool isSuccess = SecurityGuardUtils::StrToI64(Str16ToStr8(args.at(1)), eventId);
        if (!isSuccess) {
            return BAD_PARAM;
        }

        DumpEventInfo(fd, eventId);
    }
    return ERR_OK;
}

void DataCollectManagerService::DumpEventInfo(int fd, int64_t eventId)
{
    SecEvent secEvent;
    int code = DatabaseManager::GetInstance().QueryRecentEventByEventId(eventId, secEvent);
    if (code != SUCCESS) {
        SGLOGE("query event error, code=%{public}d", code);
        return;
    }
    dprintf(fd, "eventId : %ld\n", secEvent.eventId);
    dprintf(fd, "report time : %s\n", secEvent.date.c_str());
    dprintf(fd, "report version : %s\n", secEvent.version.c_str());
}

ErrCode DataCollectManagerService::RequestDataSubmit(int64_t eventId, const std::string &version,
    const std::string &time, const std::string &content)
{
    SGLOGD("enter DataCollectManagerService RequestDataSubmit");
    int32_t ret = IsCallerHasApiPermission("RequestDataSubmit");
    if (ret != SUCCESS) {
        return ret;
    }
    XCollie_Utils xcollie("SGIPC_RequestDataSubmit", XCOLLIE_FLAG);
    int32_t prev = tokenBucket_.fetch_sub(1);
    if (prev <= 0) {
        tokenBucket_.fetch_add(1);
        DataStatistics::GetInstance().IncrementTokenDrop(eventId);
        SGLOGW("tokenDrop eventId=%{public}" PRId64, eventId);
        return FAILED;
    }
    SecurityCollector::Event event {};
    event.eventId = eventId;
    event.version = version;
    event.timestamp = time;
    event.content = content;
    return AcquireDataSubscribeManager::GetInstance().UploadEvent(event);
}

ErrCode DataCollectManagerService::RequestDataSubmitAsync(int64_t eventId, const std::string &version,
    const std::string &time, const std::string &content)
{
    SGLOGD("enter DataCollectManagerService RequestDataSubmitAsync");
    return RequestDataSubmit(eventId, version, time, content);
}

ErrCode DataCollectManagerService::RequestRiskData(const std::string &devId, const std::string &eventList,
    const sptr<IRemoteObject> &cb)
{
    AccessToken::AccessTokenID callerToken = IPCSkeleton::GetCallingTokenID();
    int code = AccessToken::AccessTokenKit::VerifyAccessToken(callerToken, REQUEST_PERMISSION);
    if (code != AccessToken::PermissionState::PERMISSION_GRANTED) {
        SGLOGE("caller no permission");
        return NO_PERMISSION;
    }
    AccessToken::ATokenTypeEnum tokenType = AccessToken::AccessTokenKit::GetTokenTypeFlag(callerToken);
    if (tokenType != AccessToken::ATokenTypeEnum::TOKEN_NATIVE) {
        uint64_t fullTokenId = IPCSkeleton::GetCallingFullTokenID();
        if (!AccessToken::TokenIdKit::IsSystemAppByFullTokenID(fullTokenId)) {
            SGLOGE("not system app no permission");
            return NO_SYSTEMCALL;
        }
    }
    ObtainDataEvent event;
    auto pid = IPCSkeleton::GetCallingPid();
    event.pid = pid;
    event.time = SecurityGuardUtils::GetDate();
    SGLOGI("eventList=%{public}s", eventList.c_str());
    auto promise = std::make_shared<std::promise<int32_t>>();
    auto future = promise->get_future();
    PushDataCollectTask(cb, eventList, devId, promise);
    std::chrono::milliseconds span(TIMEOUT_REPLY);
    if (future.wait_for(span) == std::future_status::timeout) {
        SGLOGE("wait for result timeout");
        event.size = 0;
    } else {
        event.size = future.get();
    }
    SGLOGI("ReportObtainDataEvent");
    BigData::ReportObtainDataEvent(event);
    return SUCCESS;
}

std::vector<SecEvent> DataCollectManagerService::GetSecEventsFromConditions(RequestCondition &condition)
{
    std::vector<SecEvent> events {};
    if (condition.beginTime.empty() && condition.endTime.empty()) {
        (void) DatabaseManager::GetInstance().QueryEventByEventId(RISK_TABLE, condition.riskEvent, events);
    } else {
        (void) DatabaseManager::GetInstance().QueryEventByEventIdAndDate(RISK_TABLE, condition.riskEvent, events,
            condition.beginTime, condition.endTime);
    }
    return events;
}

void to_json(nlohmann::json &jsonObj, const SecEvent &eventDataSt)
{
    jsonObj = nlohmann::json {
        { "eventId", eventDataSt.eventId },
        { "version", eventDataSt.version },
        { "date", eventDataSt.date },
        { "content", eventDataSt.content },
        { "userId", eventDataSt.userId },
        { "deviceId", eventDataSt.deviceId },
    };
}

void DataCollectManagerService::PushDataCollectTask(const sptr<IRemoteObject> &object,
    std::string conditions, std::string devId, std::shared_ptr<std::promise<int32_t>> promise)
{
    auto task = [object, conditions, devId, promise] () mutable {
        auto proxy = iface_cast<IDataCollectManagerCallback>(object);
        if (proxy == nullptr) {
            promise->set_value(0);
            return;
        }
        RequestCondition reqCondition {};
        DataFormat::ParseConditions(conditions, reqCondition);
        if (reqCondition.riskEvent.empty() && reqCondition.auditEvent.empty()) {
            SGLOGE("reqCondition no permission");
            std::string empty;
            proxy->ResponseRiskData(devId, empty, FINISH);
            promise->set_value(0);
            return;
        }

        std::vector<SecEvent> events = GetSecEventsFromConditions(reqCondition);
        size_t curIndex = 0;
        size_t lastIndex = curIndex + MAX_DISTRIBUTE_LENS;
        size_t maxIndex = events.size();
        promise->set_value(maxIndex);
        SGLOGI("events size=%{public}zu", maxIndex);
        std::vector<SecEvent> dispatchVec;
        while (lastIndex < maxIndex) {
            dispatchVec.assign(events.begin() + curIndex, events.begin() + lastIndex);
            std::string dispatch = nlohmann::json(dispatchVec).dump();
            SGLOGD("dispatch size=%{public}zu", dispatch.size());
            (void) proxy->ResponseRiskData(devId, dispatch, CONTINUE);
            curIndex = lastIndex;
            lastIndex = curIndex + MAX_DISTRIBUTE_LENS;
        }

        // last dispatch
        dispatchVec.assign(events.begin() + curIndex, events.end());
        std::string dispatch = nlohmann::json(dispatchVec).dump();
        (void) proxy->ResponseRiskData(devId, dispatch, FINISH);
        SGLOGI("ResponseRiskData FINISH");
    };
    ffrt::submit(task);
}

void DataCollectManagerService::OnAddSystemAbility(int32_t systemAbilityId, const std::string& deviceId)
{
    SGLOGI("OnAddSystemAbility, systemAbilityId=%{public}d", systemAbilityId);
}

void DataCollectManagerService::OnRemoveSystemAbility(int32_t systemAbilityId, const std::string& deviceId)
{
    SGLOGW("OnRemoveSystemAbility, systemAbilityId=%{public}d", systemAbilityId);
}

ErrCode DataCollectManagerService::Subscribe(const SecurityCollector::SecurityCollectorSubscribeInfo &subscribeInfo,
    const sptr<IRemoteObject> &cb, const std::string &clientId)
{
    SGLOGD("DataCollectManagerService, start subscribe");
    int32_t ret = FAILED;
    SgSubscribeEvent event;
    event.pid = IPCSkeleton::GetCallingPid();
    event.time = SecurityGuardUtils::GetDate();
    event.eventId = subscribeInfo.GetEvent().eventId;
    if (subscribeInfo.GetEventGroup() == "") {
        ret = IsCallerHasApiPermission("Subscribe");
    } else if (subscribeInfo.GetEventGroup() == "auditGroup") {
        ret = IsEventGroupHasPublicPermission(subscribeInfo.GetEventGroup(), std::vector<int64_t>{event.eventId});
    } else {
        ret = IsEventGroupHasPermission(subscribeInfo.GetEventGroup(), std::vector<int64_t>{event.eventId});
    }
    if (ret != SUCCESS) {
        event.ret = ret;
        BigData::ReportSgSubscribeEvent(event);
        return ret;
    }
    XCollie_Utils xcollie("SGIPC_Subscribe", XCOLLIE_FLAG);
    ret = SetDeathCallBack(event, cb);
    if (ret != SUCCESS) {
        return ret;
    }
    ret = AcquireDataSubscribeManager::GetInstance().InsertSubscribeRecord(subscribeInfo, cb, clientId);
    event.ret = ret;
    SGLOGI("DataCollectManagerService, InsertSubscribeRecord eventId=%{public}" PRId64, event.eventId);
    BigData::ReportSgSubscribeEvent(event);
    return ret;
}

ErrCode DataCollectManagerService::Unsubscribe(const SecurityCollector::SecurityCollectorSubscribeInfo &subscribeInfo,
    const sptr<IRemoteObject> &cb, const std::string &clientId)
{
    int32_t ret = FAILED;
    SgUnsubscribeEvent event;
    event.pid = IPCSkeleton::GetCallingPid();
    event.time = SecurityGuardUtils::GetDate();
    if (subscribeInfo.GetEventGroup() == "") {
        ret = IsCallerHasApiPermission("UnSubscribe");
    } else if (subscribeInfo.GetEventGroup() == "auditGroup") {
        ret = IsEventGroupHasPublicPermission(subscribeInfo.GetEventGroup(),
            std::vector<int64_t>{subscribeInfo.GetEvent().eventId});
    } else {
        ret = IsEventGroupHasPermission(subscribeInfo.GetEventGroup(),
            std::vector<int64_t>{subscribeInfo.GetEvent().eventId});
    }
    if (ret != SUCCESS) {
        event.ret = ret;
        BigData::ReportSgUnsubscribeEvent(event);
        return ret;
    }
    XCollie_Utils xcollie("SGIPC_Unsubscribe", XCOLLIE_FLAG);
    sptr<IRemoteObject::DeathRecipient> deathRecipient;
    {
        std::lock_guard<ffrt::mutex> lock(mutex_);
        deathRecipient = deathRecipient_;
    }
    if (deathRecipient != nullptr) {
        // RemoveDeathRecipient 是跨进程 IPC，放到锁外执行
        cb->RemoveDeathRecipient(deathRecipient);
    }
    ret = AcquireDataSubscribeManager::GetInstance().RemoveSubscribeRecord(subscribeInfo.GetEvent().eventId, cb,
        clientId);
    event.ret = ret;
    SGLOGI("DataCollectManagerService, RemoveSubscribeRecord ret=%{public}d", ret);
    BigData::ReportSgUnsubscribeEvent(event);
    return ret;
}

void DataCollectManagerService::QuerySecurityEventCallBack(sptr<ISecurityEventQueryCallback> proxy,
    std::vector<SecurityCollector::SecurityEvent> events)
{
    int32_t step = MAX_ON_QUERY_SIZE;
    if (events.size() > 0 && events.size() <= static_cast<size_t>(MAX_ON_QUERY_SIZE)) {
        proxy->OnQuery(events);
    } else if (events.size() > static_cast<size_t>(MAX_ON_QUERY_SIZE)) {
        std::vector<SecurityCollector::SecurityEvent>::iterator curPtr = events.begin();
        std::vector<SecurityCollector::SecurityEvent>::iterator endPtr = events.end();
        std::vector<SecurityCollector::SecurityEvent>::iterator end;
        while (curPtr < endPtr) {
            end = endPtr - curPtr > step ? step + curPtr : endPtr;
            step = endPtr - curPtr > step ? step : endPtr - curPtr;
            proxy->OnQuery(std::vector<SecurityCollector::SecurityEvent>(curPtr, end));
            curPtr += step;
        }
    }
}

bool DataCollectManagerService::QueryEventByRuler(sptr<ISecurityEventQueryCallback> proxy,
    SecurityCollector::SecurityEventRuler ruler)
{
    EventCfg config;
    bool isSuccess = ConfigDataManager::GetInstance().GetEventConfig(ruler.GetEventId(), config);
    if (!isSuccess) {
        SGLOGE("GetEventConfig error, eventId is 0x%{public}" PRIx64, ruler.GetEventId());
        return false;
    }
    std::vector<SecurityCollector::SecurityEvent> replyEvents;
    std::vector<int64_t> eventIds{ruler.GetEventId()};
    SGLOGD("eventType is %{public}u", config.eventType);
    if (config.eventType == 1) { // query in collector
        int32_t code = FAILED;
        if (config.prog == "security_guard") {
            code = SecurityCollector::DataCollection::GetInstance().QuerySecurityEvent({ruler}, replyEvents);
        } else {
            code = SecurityCollector::CollectorManager::GetInstance().QuerySecurityEvent(
                {ruler}, replyEvents);
        }
        if (code != SUCCESS) {
            return false;
        }
        QuerySecurityEventCallBack(proxy, replyEvents);
    } else { // query in db
        std::vector<SecEvent> events;
        if (ruler.GetBeginTime().empty() && ruler.GetEndTime().empty()) {
            (void) DatabaseManager::GetInstance().QueryEventByEventId(ruler.GetEventId(), events);
        } else {
            (void) DatabaseManager::GetInstance().QueryEventByEventIdAndDate(RISK_TABLE, eventIds, events,
                ruler.GetBeginTime(), ruler.GetEndTime());
        }
        std::transform(events.begin(), events.end(),
            std::back_inserter(replyEvents), [] (SecEvent event) {
            return SecurityCollector::SecurityEvent(event.eventId, event.version, event.content, event.date);
        });
        QuerySecurityEventCallBack(proxy, replyEvents);
    }
    return true;
}

ErrCode DataCollectManagerService::QuerySecurityEventById(const std::vector<SecurityCollector::SecurityEventRuler>
    &rulers, const sptr<IRemoteObject> &cb, const std::string &eventGroup)
{
    SGLOGD("enter DataCollectManagerService QuerySecurityEventById");
    int32_t ret = IsEventGroupHasPublicPermission(eventGroup, std::vector<int64_t>{});
    if (ret != SUCCESS) {
        return ret;
    }
    XCollie_Utils xcollie("SGIPC_QuerySecurityEventById", XCOLLIE_FLAG);
    auto proxy = iface_cast<ISecurityEventQueryCallback>(cb);
    if (proxy == nullptr) {
        SGLOGI("proxy is null");
        return NULL_OBJECT;
    }
    const int64_t queryPorcInfoEventId = 1011015023;
    std::unordered_set<int64_t> eventIds = {queryPorcInfoEventId};
    auto task = [proxy, rulers, eventIds] {
        std::string errEventIds;
        for (auto &ruler : rulers) {
            if (eventIds.count(ruler.GetEventId()) == 0) {
                SGLOGE("eventid not in eventid list eventId=%{public}" PRId64, ruler.GetEventId());
                errEventIds.append(std::to_string(ruler.GetEventId()) + " ");
                continue;
            }
            if (!QueryEventByRuler(proxy, ruler)) {
                errEventIds.append(std::to_string(ruler.GetEventId()) + " ");
            }
        }
        if (!errEventIds.empty()) {
            std::string message = "QuerySecurityEvent " + errEventIds + "failed";
            SGLOGD("QuerySecurityEvent failed");
            proxy->OnError(message);
            return;
        }
        proxy->OnComplete();
    };
    ffrt::submit(task);
    return SUCCESS;
}

ErrCode DataCollectManagerService::QuerySecurityEvent(const std::vector<SecurityCollector::SecurityEventRuler> &rulers,
    const sptr<IRemoteObject> &cb, const std::string &eventGroup)
{
    SGLOGI("enter DataCollectManagerService QuerySecurityEvent");
    int32_t ret = 0;
    if (eventGroup == "") {
        ret = IsCallerHasApiPermission("QuerySecurityEvent");
    } else {
        ret = IsEventGroupHasPermission(eventGroup, std::vector<int64_t>{});
    }
    if (ret != SUCCESS) {
        return ret;
    }
    XCollie_Utils xcollie("SGIPC_QuerySecurityEvent", XCOLLIE_FLAG);
    auto proxy = iface_cast<ISecurityEventQueryCallback>(cb);
    if (proxy == nullptr) {
        SGLOGI("proxy is null");
        return NULL_OBJECT;
    }
    auto task = [proxy, rulers, eventGroup] {
        HandleQuerySecurityEvent(proxy, rulers, eventGroup);
    };
    ffrt::submit(task);
    return SUCCESS;
}

DataCollectManagerService::ClassifiedRulers DataCollectManagerService::ClassifyRulers(
    const std::vector<SecurityCollector::SecurityEventRuler> &rulers, const EventGroupCfg &config)
{
    ClassifiedRulers result;
    for (const auto &ruler : rulers) {
        if (config.eventList.find(ruler.GetEventId()) == config.eventList.end()) {
            SGLOGE("eventid not in eventid list eventId=%{public}" PRId64, ruler.GetEventId());
            result.invalidEventIds.push_back(ruler.GetEventId());
            continue;
        }
        EventCfg cfg;
        if (!ConfigDataManager::GetInstance().GetEventConfig(ruler.GetEventId(), cfg)) {
            SGLOGE("GetEventConfig error, eventId is 0x%{public}" PRIx64, ruler.GetEventId());
            result.invalidEventIds.push_back(ruler.GetEventId());
            continue;
        }
        if (cfg.eventType == 1) { // query in collector
            if (cfg.prog == "security_guard") {
                result.securityGuardRulers.push_back(ruler);
            } else {
                result.securityCollectorRulers.push_back(ruler);
            }
        } else { // query in db
            result.dbRulers.push_back(ruler);
        }
    }
    return result;
}

void DataCollectManagerService::HandleQuerySecurityEvent(sptr<ISecurityEventQueryCallback> proxy,
    const std::vector<SecurityCollector::SecurityEventRuler> &rulers, const std::string &eventGroup)
{
    EventGroupCfg config {};
    if (!ConfigDataManager::GetInstance().GetEventGroupConfig(eventGroup, config)) {
        SGLOGE("get event group config fail group = %{public}s", eventGroup.c_str());
        return;
    }

    auto classified = ClassifyRulers(rulers, config);
    std::vector<int64_t> failedIds = classified.invalidEventIds;

    if (!classified.securityGuardRulers.empty()) {
        auto ids = QuerySecurityGuardBatchAndCallback(classified.securityGuardRulers, proxy);
        failedIds.insert(failedIds.end(), ids.begin(), ids.end());
    }
    if (!classified.securityCollectorRulers.empty()) {
        auto ids = QuerySecurityCollectorBatchAndCallback(classified.securityCollectorRulers, proxy);
        failedIds.insert(failedIds.end(), ids.begin(), ids.end());
    }
    for (auto &ruler : classified.dbRulers) {
        if (!QueryEventByRuler(proxy, ruler)) {
            failedIds.push_back(ruler.GetEventId());
        }
    }

    if (!failedIds.empty()) {
        std::string errEventIds;
        for (int64_t id : failedIds) {
            errEventIds.append(std::to_string(id) + " ");
        }
        std::string message = "QuerySecurityEvent " + errEventIds + "failed";
        SGLOGE("QuerySecurityEvent failed");
        proxy->OnError(message);
        return;
    }
    proxy->OnComplete();
}
std::vector<int64_t> DataCollectManagerService::QuerySecurityGuardBatchAndCallback(
    const std::vector<SecurityCollector::SecurityEventRuler> &rulers,
    const sptr<ISecurityEventQueryCallback> &proxy)
{
    std::vector<SecurityCollector::SecurityEvent> replyEvents;
    std::vector<int64_t> failedIds;
    SecurityCollector::DataCollection::GetInstance().QuerySecurityEventBatch(rulers, replyEvents, failedIds);
    if (!replyEvents.empty()) {
        QuerySecurityEventCallBack(proxy, replyEvents);
    }
    return failedIds;
}
std::vector<int64_t> DataCollectManagerService::QuerySecurityCollectorBatchAndCallback(
    const std::vector<SecurityCollector::SecurityEventRuler> &rulers,
    const sptr<ISecurityEventQueryCallback> &proxy)
{
    std::vector<SecurityCollector::SecurityEvent> replyEvents;
    std::vector<int64_t> failedIds;
    SecurityCollector::CollectorManager::GetInstance().QuerySecurityEventBatch(rulers, replyEvents, failedIds);
    if (!replyEvents.empty()) {
        QuerySecurityEventCallBack(proxy, replyEvents);
    }
    return failedIds;
}

void DataCollectManagerService::SubscriberDeathRecipient::OnRemoteDied(const wptr<IRemoteObject> &remote)
{
    SGLOGI("enter OnRemoteDied");
    if (remote == nullptr) {
        SGLOGE("remote object is nullptr");
        return;
    }

    sptr<IRemoteObject> object = remote.promote();
    if (object == nullptr) {
        SGLOGE("object is nullptr");
        return;
    }
    sptr<DataCollectManagerService> service = service_.promote();
    if (service == nullptr) {
        SGLOGE("service is nullptr");
        return;
    }
    AcquireDataSubscribeManager::GetInstance().RemoveSubscribeRecordOnRemoteDied(object);
    sptr<IRemoteObject::DeathRecipient> deathRecipient;
    {
        // deathRecipient_ 可能被并发 SetDeathCallBack 改写，先快照再在锁外移除，避免数据竞争
        std::lock_guard<ffrt::mutex> lock(service->mutex_);
        deathRecipient = service->deathRecipient_;
    }
    if (object->IsProxyObject() && deathRecipient != nullptr) {
        object->RemoveDeathRecipient(deathRecipient);
    }
    SGLOGI("end OnRemoteDied");
}

ErrCode DataCollectManagerService::CollectorStart(
    const SecurityCollector::SecurityCollectorSubscribeInfo &subscribeInfo, const sptr<IRemoteObject> &cb)
{
    SGLOGI("enter DataCollectManagerService CollectorStart.");
    int32_t code = IsCallerHasApiPermission("CollectorStart");
    if (code != SUCCESS) {
        return code;
    }
    XCollie_Utils xcollie("SGIPC_CollectorStart", XCOLLIE_FLAG);
    EventCfg config;
    if (!ConfigDataManager::GetInstance().GetEventConfig(subscribeInfo.GetEvent().eventId, config)) {
        SGLOGE("GetEventConfig error, eventId is 0x%{public}" PRIx64, subscribeInfo.GetEvent().eventId);
        return BAD_PARAM;
    }
    auto eventHandler = [this] (const std::string &appName, const sptr<IRemoteObject> &remote,
        const SecurityCollector::Event &event) {
        SGLOGD("eventid:%{public}" PRId64 " callback default", event.eventId);
        auto reportEvent = [event] () {
            auto info = std::make_shared<SecurityGuard::EventInfo>(event.eventId, event.version, event.content);
            SecurityGuard::NativeDataCollectKit::ReportSecurityInfo(info);
        };
        reportEvent();
        return;
    };
    if (config.prog == "security_guard") {
        auto subscriber = std::make_shared<SecurityCollector::SecurityCollectorSubscriber>("security_guard",
            subscribeInfo, nullptr, eventHandler);
        if (!SecurityCollector::SecurityCollectorRunManager::GetInstance().StartCollector(subscriber)) {
            return BAD_PARAM;
        }
        return SUCCESS;
    } else {
        code = SecurityCollector::CollectorManager::GetInstance().CollectorStart(subscribeInfo);
        if (code != SUCCESS) {
            SGLOGI("CollectorStart failed, code=%{public}d", code);
            return code;
        }
    }
    return SUCCESS;
}

ErrCode DataCollectManagerService::CollectorStop(const SecurityCollector::SecurityCollectorSubscribeInfo &subscribeInfo,
    const sptr<IRemoteObject> &cb)
{
    SGLOGI("enter DataCollectManagerService CollectorStop.");
    int32_t code = IsCallerHasApiPermission("CollectorStop");
    if (code != SUCCESS) {
        return code;
    }
    XCollie_Utils xcollie("SGIPC_CollectorStop", XCOLLIE_FLAG);
    EventCfg config;
    if (!ConfigDataManager::GetInstance().GetEventConfig(subscribeInfo.GetEvent().eventId, config)) {
        SGLOGE("GetEventConfig error, eventId is 0x%{public}" PRIx64, subscribeInfo.GetEvent().eventId);
        return BAD_PARAM;
    }
    auto eventHandler = [this] (const std::string &appName, const sptr<IRemoteObject> &remote,
        const SecurityCollector::Event &event) {
        return;
    };
    if (config.prog == "security_guard") {
        auto subscriber = std::make_shared<SecurityCollector::SecurityCollectorSubscriber>("security_guard",
            subscribeInfo, nullptr, eventHandler);
        if (!SecurityCollector::SecurityCollectorRunManager::GetInstance().StopCollector(subscriber)) {
            return BAD_PARAM;
        }
        return SUCCESS;
    } else {
        code = SecurityCollector::CollectorManager::GetInstance().CollectorStop(subscribeInfo);
        if (code != SUCCESS) {
            SGLOGI("CollectorStop failed, code=%{public}d", code);
            return code;
        }
    }
    return SUCCESS;
}

int32_t DataCollectManagerService::IsCallerHasPublicPermissions(
    const AccessToken::AccessTokenID &callerToken, const std::set<std::string> &permissions)
{
    if (std::any_of(permissions.cbegin(), permissions.cend(),
        [callerToken](const std::string &per) {
        int code = AccessToken::AccessTokenKit::VerifyAccessToken(callerToken, per);
        return code == AccessToken::PermissionState::PERMISSION_GRANTED;
    })) {
        return SUCCESS;
    }
    SGLOGE("caller no permission");
    return NO_PERMISSION;
}

int32_t DataCollectManagerService::IsCallerHasSystemPermission(const AccessToken::AccessTokenID &callerToken)
{
    AccessToken::ATokenTypeEnum tokenType = AccessToken::AccessTokenKit::GetTokenTypeFlag(callerToken);
    if (tokenType != AccessToken::ATokenTypeEnum::TOKEN_NATIVE) {
        uint64_t fullTokenId = IPCSkeleton::GetCallingFullTokenID();
        if (!AccessToken::TokenIdKit::IsSystemAppByFullTokenID(fullTokenId)) {
            SGLOGE("not system app no permission");
            return NO_SYSTEMCALL;
        }
    }
    return SUCCESS;
}

int32_t DataCollectManagerService::IsCallerHasApiPermission(const std::string &api)
{
    if (g_apiPermissionsMap.count(api) == 0) {
        SGLOGE("api not in map");
        return FAILED;
    }
    AccessToken::AccessTokenID callerToken = IPCSkeleton::GetCallingTokenID();
    int32_t code = IsCallerHasPublicPermissions(callerToken, g_apiPermissionsMap.at(api));
    if (code != SUCCESS) {
        return code;
    }
    code = IsCallerHasSystemPermission(callerToken);
    if (code != SUCCESS) {
        return code;
    }
    return SUCCESS;
}

// 验收: Client 扩展参数 — CreateAuthEventClient 参数从 timeoutAllowFlag 改为 defaultTimeoutStrategy + defaultTimeoutMs
#ifdef SECURITY_GUARD_AUTH_EVENT_ENABLE
// 按 calling token 取调用方名：HAP 取 bundleName，native 进程取 processName，随会话缓存供 ClientInfo 补全
static std::string GetCallingBundleName()
{
    AccessToken::AccessTokenID tokenId = IPCSkeleton::GetCallingTokenID();
    AccessToken::ATokenTypeEnum tokenType = AccessToken::AccessTokenKit::GetTokenTypeFlag(tokenId);
    if (tokenType == AccessToken::ATokenTypeEnum::TOKEN_HAP) {
        AccessToken::HapTokenInfo hapTokenInfo;
        int32_t ret = AccessToken::AccessTokenKit::GetHapTokenInfo(tokenId, hapTokenInfo);
        if (ret != 0) {
            SGLOGE("failed to get hap token info, ret=%{public}d", ret);
            return "";
        }
        return hapTokenInfo.bundleName;
    }
    if (tokenType == AccessToken::ATokenTypeEnum::TOKEN_NATIVE) {
        AccessToken::NativeTokenInfo nativeTokenInfo;
        int32_t ret = AccessToken::AccessTokenKit::GetNativeTokenInfo(tokenId, nativeTokenInfo);
        if (ret != 0) {
            SGLOGE("failed to get native token info, ret=%{public}d", ret);
            return "";
        }
        return nativeTokenInfo.processName;
    }
    SGLOGE("unsupported token type=%{public}d", static_cast<int32_t>(tokenType));
    return "";
}

ErrCode DataCollectManagerService::CreateAuthEventClient(const sptr<IRemoteObject> &cb,
    int32_t timeoutAllowFlag, sptr<IRemoteObject> &session)
{
    SGLOGI("CreateAuthEventClient, timeoutAllowFlag=%{public}d", timeoutAllowFlag);
    int32_t code = AuthEventSubscribeManager::GetInstance().IsCallerAllowed();
    if (code != SUCCESS) {
        return code;
    }
    if (cb == nullptr) {
        SGLOGE("cb is null");
        return BAD_PARAM;
    }
    XCollie_Utils xcollie("SGIPC_CreateAuthEventClient", XCOLLIE_FLAG);
    CreateClientParams params;
    params.callerPid = IPCSkeleton::GetCallingPid();
    params.callerUid = static_cast<int32_t>(IPCSkeleton::GetCallingAppUid());
    params.timeoutAllowFlag = timeoutAllowFlag;
    params.defaultTimeoutMs = AUTH_RESULT_TIMEOUT_MS;
    params.callback = cb;
    params.bundleName = GetCallingBundleName();
    return AuthEventSubscribeManager::GetInstance().CreateAuthEventClient(params, session);
}
#else
ErrCode DataCollectManagerService::CreateAuthEventClient(const sptr<IRemoteObject> &cb,
    int32_t timeoutAllowFlag, sptr<IRemoteObject> &session)
{
    (void)cb;
    (void)timeoutAllowFlag;
    session = nullptr;
    return API_SUPPORT_ERROR;
}
#endif

// 验收: Provider 接入 — 创建 Provider 会话入口，转调 AuthCoordinator
#ifdef SECURITY_GUARD_AUTH_EVENT_ENABLE
ErrCode DataCollectManagerService::CreateAuthProvider(const sptr<IRemoteObject> &cb,
    const std::string &serviceId, sptr<IRemoteObject> &provider)
{
    SGLOGI("CreateAuthProvider, serviceId=%{public}s", serviceId.c_str());
    // IsProviderAllowed 内含系统应用校验(202) + 权限校验(201)
    int32_t code = AuthCoordinator::GetInstance().IsProviderAllowed();
    if (code != SUCCESS) {
        return code;
    }
    if (cb == nullptr) {
        SGLOGE("cb is null");
        return BAD_PARAM;
    }
    XCollie_Utils xcollie("SGIPC_CreateAuthProvider", XCOLLIE_FLAG);
    pid_t callerPid = IPCSkeleton::GetCallingPid();
    int32_t callerUid = static_cast<int32_t>(IPCSkeleton::GetCallingAppUid());
    return AuthCoordinator::GetInstance().CreateAuthProvider(callerPid, callerUid, cb, serviceId, provider);
}
#else
ErrCode DataCollectManagerService::CreateAuthProvider(const sptr<IRemoteObject> &cb,
    const std::string &serviceId, sptr<IRemoteObject> &provider)
{
    (void)cb;
    (void)serviceId;
    provider = nullptr;
    return API_SUPPORT_ERROR;
}
#endif

int32_t DataCollectManagerService::IsEventGroupHasPublicPermission(const std::string &eventGroup,
    const std::vector<int64_t> &eventIds)
{
    EventGroupCfg config {};
    if (!ConfigDataManager::GetInstance().GetEventGroupConfig(eventGroup, config)) {
        SGLOGE("get event group config fail group = %{public}s", eventGroup.c_str());
        return BAD_PARAM;
    }
    for (int64_t eventId : eventIds) {
        if (config.eventList.count(eventId) == 0) {
            SGLOGE("eventid not in eventid list eventId=%{public}" PRId64, eventId);
            return BAD_PARAM;
        }
    }
    AccessToken::AccessTokenID callerToken = IPCSkeleton::GetCallingTokenID();
    return IsCallerHasPublicPermissions(callerToken, config.permissionList);
}

int32_t DataCollectManagerService::IsEventGroupHasPermission(const std::string &eventGroup,
    const std::vector<int64_t> &eventIds)
{
    int32_t code = IsEventGroupHasPublicPermission(eventGroup, eventIds);
    if (code != SUCCESS) {
        return code;
    }
    AccessToken::AccessTokenID callerToken = IPCSkeleton::GetCallingTokenID();
    return IsCallerHasSystemPermission(callerToken);
}

int32_t DataCollectManagerService::WriteRemoteFileToLocal(int fd, const std::string &realPath)
{
    FdsanFd currentFd(fd);
    FdsanFd outputFd(dup(currentFd.Get()));
    currentFd.Reset();
    if (outputFd.Get() < 0) {
        SGLOGE("dup fd fail reason %{public}s", strerror(errno));
        return FAILED;
    }
    FdsanFd inputFd(open(realPath.c_str(), O_WRONLY | O_NOFOLLOW | O_CLOEXEC | O_CREAT | O_TRUNC, S_IRUSR | S_IWUSR));
    if (inputFd.Get() < 0) {
        outputFd.Reset();
        SGLOGE("open file fail reason %{public}s", strerror(errno));
        return FAILED;
    }
    auto buffer = std::make_unique<char[]> (CFG_FILE_BUFF_SIZE);
    int offset = -1;
    while ((offset = read(outputFd.Get(), buffer.get(), CFG_FILE_BUFF_SIZE)) > 0) {
        if (offset > CFG_FILE_MAX_SIZE) {
            outputFd.Reset();
            inputFd.Reset();
            SGLOGE("file is empty or too large, len = %{public}d", offset);
            return BAD_PARAM;
        }
        if (write(inputFd.Get(), buffer.get(), offset) < 0) {
            inputFd.Reset();
            outputFd.Reset();
            SGLOGE("write file to the tmp dir failed");
            return FAILED;
        }
    }
    inputFd.Reset();
    if (fsync(outputFd.Get()) != 0) {
        SGLOGE("fsync failed");
        outputFd.Reset();
        return FAILED;
    }
    outputFd.Reset();
    return SUCCESS;
}

bool DataCollectManagerService::ParseTrustListFile(const std::string &trustListFile)
{
    if (trustListFile.empty()) {
        SGLOGE("path is empty");
        return false;
    }
    std::ifstream stream(trustListFile, std::ios::in);
    if (!stream.is_open()) {
        SGLOGE("stream error");
        return false;
    }
    stream.seekg(0, std::ios::end);
    std::ios::pos_type cfgFileMaxSize = 1 * 1024 * 1024;
    std::ios::pos_type len = stream.tellg();
    if (len == 0 || len > cfgFileMaxSize) {
        SGLOGE("stream is empty or too large");
        stream.close();
        return false;
    }
    stream.seekg(0, std::ios_base::beg);
    nlohmann::json jsonObj = nlohmann::json::parse(stream, nullptr, false);
    stream.close();
    if (jsonObj.is_discarded()) {
        SGLOGE("json is discarded");
        return false;
    }

    if (!jsonObj.contains("trust_list_config") || !jsonObj["trust_list_config"].is_array()) {
        return false;
    }

    for (const auto &ele : jsonObj["trust_list_config"]) {
        if (!ele.contains("name") || !ele["name"].is_string()) {
            return false;
        }
        g_configCacheFilesSet.emplace(ele["name"]);
    }

    return true;
}

ErrCode DataCollectManagerService::ConfigUpdate(int fd, const std::string& name)
{
    SGLOGI("enter DataCollectManagerService ConfigUpdate.");
    int32_t code = IsCallerHasApiPermission("ConfigUpdate");
    if (code != SUCCESS) {
        return code;
    }
    XCollie_Utils xcollie("SGIPC_ConfigUpdate", XCOLLIE_FLAG);
    {
        std::lock_guard<ffrt::mutex> lock(g_configCacheMutex);
        if (!ParseTrustListFile(TRUST_LIST_FILE_PATH)) {
            return BAD_PARAM;
        }
        if (g_configCacheFilesSet.empty() || !g_configCacheFilesSet.count(name)) {
            return BAD_PARAM;
        }
    }
    const std::string &realPath = CONFIG_ROOT_PATH + "tmp/" + name;
    SGLOGI("config file is %{private}s, fd is %{public}d", realPath.c_str(), fd);
    std::string tmpPath = realPath + "." + std::to_string(IPCSkeleton::GetCallingPid()) + "." +
        std::to_string(gettid()) + ".t";
    int32_t ret = WriteRemoteFileToLocal(fd, tmpPath);
    if (ret != SUCCESS) {
        SGLOGE("write remote file to local fail");
        return ret;
    }
    if (rename(tmpPath.c_str(), realPath.c_str()) != 0) {
        SGLOGE("remote file rename fail");
        (void)unlink(tmpPath.c_str());
        return FAILED;
    }
    (void)unlink(tmpPath.c_str());
    void *handle = dlopen("libsg_config_manager.z.so", RTLD_LAZY);
    if (handle == nullptr) {
        SGLOGE("dlopen error: %{public}s", dlerror());
        return FAILED;
    }
    auto func = (UpdateConfigFunc)dlsym(handle, "UpdateConfig");
    if (func == nullptr) {
        SGLOGE("dlsym error: %{public}s", dlerror());
        dlclose(handle);
        return FAILED;
    }
    if (!func(realPath)) {
        SGLOGE("update config fail");
        dlclose(handle);
        return FAILED;
    }
    dlclose(handle);
    return SUCCESS;
}

int32_t DataCollectManagerService::QueryEventConfig(std::string &result)
{
    SGLOGI("Start DataCollectManagerService::QueryEventConfig");
    std::vector<EventCfg> eventConfigs = ConfigDataManager::GetInstance().GetAllEventConfigs();
    nlohmann::json resultObj = nlohmann::json::array();
    for (const auto& event : eventConfigs) {
        nlohmann::json jObject;
        jObject["eventId"] = event.eventId;
        jObject["eventName"] = event.eventName;
        jObject["version"] = event.version;
        jObject["eventType"] = event.eventType;
        jObject["collectOnStart"] = event.collectOnStart;
        jObject["dataSensitivityLevel"] = event.dataSensitivityLevel;
        jObject["discardEventWhiteList"] = event.discardEventWhiteList;
        jObject["storageRamNums"] = event.storageRamNums;
        jObject["storageRomNums"] = event.storageRomNums;
        jObject["storageTime"] = event.storageTime;
        jObject["owner"] = event.owner;
        jObject["source"] = event.source;
        jObject["dbTable"] = event.dbTable;
        jObject["prog"] = event.prog;
        jObject["isBatchUpload"] = event.isBatchUpload;
        resultObj.push_back(jObject);
    }
    result = resultObj.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
    return SUCCESS;
}

ErrCode DataCollectManagerService::QuerySecurityEventConfig(std::string &result)
{
    SGLOGI("enter QuerySecurityEventConfig");
    int32_t ret = IsCallerHasApiPermission("QuerySecurityEventConfig");
    if (ret != SUCCESS) {
        return ret;
    }
    return QueryEventConfig(result);
}

ErrCode DataCollectManagerService::AddFilter(const SecurityEventFilter &subscribeMute, const std::string &clientId)
{
    SGLOGI("enter DataCollectManagerService AddFilter.");
    int32_t ret = FAILED;
    SgSubscribeEvent event;
    EventMuteFilter filter = subscribeMute.GetMuteFilter();
    event.pid = IPCSkeleton::GetCallingPid();
    event.time = SecurityGuardUtils::GetDate();
    event.eventId = filter.eventId;
    std::string eventGroup = AcquireDataSubscribeManager::GetInstance().GetCurrentClientGroup(clientId);
    if (eventGroup == "securityGroup") {
        ret = IsEventGroupHasPermission(eventGroup, std::vector<int64_t>{filter.eventId});
    } else {
        ret = IsEventGroupHasPublicPermission(eventGroup, std::vector<int64_t>{filter.eventId});
    }
    if (ret != SUCCESS) {
        event.ret = ret;
        BigData::ReportSetMuteEvent(event);
        return ret;
    }
    XCollie_Utils xcollie("SGIPC_AddFilter", XCOLLIE_FLAG);
    ret = AcquireDataSubscribeManager::GetInstance().InsertSubscribeMute(filter, clientId);
    if (ret != SUCCESS) {
        SGLOGE("InsertSubscribeMute fail");
        event.ret = ret;
        BigData::ReportSetMuteEvent(event);
        return ret;
    }
    event.ret = ret;
    BigData::ReportSetMuteEvent(event);
    return ret;
}

ErrCode DataCollectManagerService::RemoveFilter(const SecurityEventFilter &subscribeMute, const std::string &clientId)
{
    SGLOGI("enter DataCollectManagerService RemoveFilter.");
    SgSubscribeEvent event;
    EventMuteFilter filter = subscribeMute.GetMuteFilter();
    event.pid = IPCSkeleton::GetCallingPid();
    event.time = SecurityGuardUtils::GetDate();
    event.eventId = filter.eventId;
    std::string eventGroup = AcquireDataSubscribeManager::GetInstance().GetCurrentClientGroup(clientId);
    int32_t ret = 0;
    if (eventGroup == "securityGroup") {
        ret = IsEventGroupHasPermission(eventGroup, std::vector<int64_t>{filter.eventId});
    } else {
        ret = IsEventGroupHasPublicPermission(eventGroup, std::vector<int64_t>{filter.eventId});
    }
    if (ret != SUCCESS) {
        event.ret = ret;
        BigData::ReportSetUnMuteEvent(event);
        return ret;
    }
    XCollie_Utils xcollie("SGIPC_RemoveFilter", XCOLLIE_FLAG);
    ret = AcquireDataSubscribeManager::GetInstance().RemoveSubscribeMute(filter, clientId);
    if (ret != SUCCESS) {
        SGLOGE("fail to RemoveSubscribeMute");
        event.ret = ret;
        BigData::ReportSetUnMuteEvent(event);
        return ret;
    }
    event.ret = ret;
    BigData::ReportSetUnMuteEvent(event);
    return ret;
}

int32_t DataCollectManagerService::SetDeathCallBack(SgSubscribeEvent event, const sptr<IRemoteObject> &callback)
{
    sptr<IRemoteObject::DeathRecipient> deathRecipient;
    {
        std::lock_guard<ffrt::mutex> lock(mutex_);
        if (deathRecipient_ == nullptr) {
            deathRecipient_ = new (std::nothrow) SubscriberDeathRecipient(this);
            if (deathRecipient_ == nullptr) {
                SGLOGE("no memory");
                event.ret = NULL_OBJECT;
                BigData::ReportSgSubscribeEvent(event);
                return NULL_OBJECT;
            }
        }
        deathRecipient = deathRecipient_;
    }
    // AddDeathRecipient 是跨进程 IPC，放到锁外执行
    if (!callback->AddDeathRecipient(deathRecipient)) {
        SGLOGE("AddDeathRecipient fail");
        std::lock_guard<ffrt::mutex> lock(mutex_);
        if (deathRecipient_ == deathRecipient) {
            deathRecipient_ = nullptr;
        }
        event.ret = FAILED;
        BigData::ReportSgSubscribeEvent(event);
        return FAILED;
    }
    return SUCCESS;
}

ErrCode DataCollectManagerService::Subscribe(int64_t eventId, const std::string &clientId)
{
    SGLOGI("DataCollectManagerService, start new subscribe");
    int32_t ret = FAILED;
    SgSubscribeEvent event;
    event.pid = IPCSkeleton::GetCallingPid();
    event.time = SecurityGuardUtils::GetDate();
    event.eventId = eventId;
    std::string eventGroup = AcquireDataSubscribeManager::GetInstance().GetCurrentClientGroup(clientId);
    if (eventGroup == "securityGroup") {
        ret = IsEventGroupHasPermission(eventGroup, std::vector<int64_t>{eventId});
    } else {
        ret = IsEventGroupHasPublicPermission(eventGroup, std::vector<int64_t>{eventId});
    }
    if (ret != SUCCESS) {
        event.ret = ret;
        BigData::ReportSgSubscribeEvent(event);
        return ret;
    }
    XCollie_Utils xcollie("SGIPC_NewSubscribe", XCOLLIE_FLAG);
    ret = AcquireDataSubscribeManager::GetInstance().InsertSubscribeRecord(eventId, clientId);
    if (ret != SUCCESS) {
        SGLOGE("InsertSubscribeRecord fail");
        event.ret = ret;
        BigData::ReportSgSubscribeEvent(event);
        return ret;
    }
    event.ret = ret;
    SGLOGI("DataCollectManagerService, InsertSubscribeRecord eventId=%{public}" PRId64, event.eventId);
    BigData::ReportSgSubscribeEvent(event);
    return SUCCESS;
}

ErrCode DataCollectManagerService::Unsubscribe(int64_t eventId, const std::string &clientId)
{
    SGLOGI("DataCollectManagerService, start new Unsubscribe");
    int32_t ret = FAILED;
    SgUnsubscribeEvent event;
    event.pid = IPCSkeleton::GetCallingPid();
    event.time = SecurityGuardUtils::GetDate();
    std::string eventGroup = AcquireDataSubscribeManager::GetInstance().GetCurrentClientGroup(clientId);
    if (eventGroup == "securityGroup") {
        ret = IsEventGroupHasPermission(eventGroup, std::vector<int64_t>{eventId});
    } else {
        ret = IsEventGroupHasPublicPermission(eventGroup, std::vector<int64_t>{eventId});
    }
    if (ret != SUCCESS) {
        event.ret = ret;
        BigData::ReportSgUnsubscribeEvent(event);
        return ret;
    }
    XCollie_Utils xcollie("SGIPC_NewUnsubscribe", XCOLLIE_FLAG);
    ret = AcquireDataSubscribeManager::GetInstance().RemoveSubscribeRecord(eventId, clientId);
    if (ret != SUCCESS) {
        SGLOGE("RemoveSubscribeRecord fail");
        event.ret = ret;
        BigData::ReportSgUnsubscribeEvent(event);
        return ret;
    }
    event.ret = ret;
    SGLOGI("DataCollectManagerService, RemoveSubscribeRecord ret=%{public}d", ret);
    BigData::ReportSgUnsubscribeEvent(event);
    return ret;
}

ErrCode DataCollectManagerService::DestoryClient(const std::string &eventGroup, const std::string &clientId)
{
    SGLOGI("DataCollectManagerService, DestoryClient");
    if (eventGroup == "") {
        SGLOGE("event group empty");
        return BAD_PARAM;
    }
    int32_t ret = 0;
    if (eventGroup == "securityGroup") {
        ret = IsEventGroupHasPermission(eventGroup, {});
    } else {
        ret = IsEventGroupHasPublicPermission(eventGroup, {});
    }
    if (ret != SUCCESS) {
        SGLOGE("check permission fail");
        return ret;
    }
    XCollie_Utils xcollie("SGIPC_DestoryClient", XCOLLIE_FLAG);
    sptr<IRemoteObject> callback;
    sptr<IRemoteObject::DeathRecipient> deathRecipient;
    {
        std::lock_guard<ffrt::mutex> lock(mutex_);
        auto iter = clientCallBacks_.find(clientId);
        if (iter == clientCallBacks_.end()) {
            SGLOGE("clientId not exist");
            return BAD_PARAM;
        }
        callback = iter->second;
        deathRecipient = deathRecipient_;
    }
    // 会话销毁（含采集器 Stop、SC 跨进程退订等外部调用）与 RemoveDeathRecipient 均在锁外执行，
    // 避免持服务锁横跨外部调用
    ret = AcquireDataSubscribeManager::GetInstance().DestoryClient(eventGroup, clientId);
    if (ret != SUCCESS) {
        SGLOGI("AcquireDataSubscribeManager, DestoryClient ret=%{public}d", ret);
        return ret;
    }
    if (deathRecipient != nullptr && callback != nullptr) {
        callback->RemoveDeathRecipient(deathRecipient);
    }
    {
        std::lock_guard<ffrt::mutex> lock(mutex_);
        auto iter = clientCallBacks_.find(clientId);
        // 仅当回调槽位仍是本次快照的对象时删除，避免误删并发重新订阅产生的新槽位
        if (iter != clientCallBacks_.end() && iter->second == callback) {
            clientCallBacks_.erase(clientId);
        }
    }
    return SUCCESS;
}

ErrCode DataCollectManagerService::CreatClient(const std::string &eventGroup, const std::string &clientId,
    const sptr<IRemoteObject> &cb)
{
    SGLOGI("DataCollectManagerService, CreatClient");
    if (eventGroup == "") {
        SGLOGE("event group empty");
        return BAD_PARAM;
    }
    int32_t ret = 0;
    if (eventGroup == "securityGroup") {
        ret = IsEventGroupHasPermission(eventGroup, {});
    } else {
        ret = IsEventGroupHasPublicPermission(eventGroup, {});
    }
    if (ret != SUCCESS) {
        SGLOGE("check permission fail");
        return ret;
    }
    XCollie_Utils xcollie("SGIPC_CreateClient", XCOLLIE_FLAG);
    if (cb == nullptr) {
        SGLOGE("cb is null");
        return NULL_OBJECT;
    }
    SgSubscribeEvent event {};
    ret = AcquireDataSubscribeManager::GetInstance().CreatClient(eventGroup, clientId, cb);
    if (ret != SUCCESS) {
        SGLOGI("AcquireDataSubscribeManager, CreatClient ret=%{public}d", ret);
        return ret;
    }
    ret = SetDeathCallBack(event, cb);
    if (ret != SUCCESS) {
        AcquireDataSubscribeManager::GetInstance().DestoryClient(eventGroup, clientId);
        return ret;
    }
    {
        std::lock_guard<ffrt::mutex> lock(mutex_);
        if (clientCallBacks_.find(clientId) != clientCallBacks_.end()) {
            SGLOGE("clientId exist");
            AcquireDataSubscribeManager::GetInstance().DestoryClient(eventGroup, clientId);
            return BAD_PARAM;
        }
        clientCallBacks_[clientId] = cb;
    }
    return SUCCESS;
}

ErrCode DataCollectManagerService::QueryCodeSignInfoByPath(const int fd, const int pid, std::string &resStr)
{
    SGLOGI("enter DataCollectManagerService QueryCodeSignInfoByPath");
    AccessToken::AccessTokenID callerToken = IPCSkeleton::GetCallingTokenID();
    int32_t code = IsCallerHasPublicPermissions(callerToken, {QUERY_AUDIT_EVENT_PERMISSION});
    if (code != SUCCESS) {
        return code;
    }
    XCollie_Utils xcollie("SGIPC_QueryCodeSignInfoByPath", XCOLLIE_FLAG);
    std::string param = "fd=" + std::to_string(fd) + ",pid=" + std::to_string(pid);
    SecurityCollector::SecurityEventRuler ruler(0xffffffff06, "", "", param);
    std::vector<SecurityCollector::SecurityEvent> replyEvents {};
    int ret = SecurityCollector::DataCollection::GetInstance().QuerySecurityEvent({ruler}, replyEvents);
    if (ret != SUCCESS) {
        SGLOGE("CodeSign QuerySecurityEvent fail ret=%{public}d", ret);
        return ret;
    }
    if (replyEvents.empty()) {
        SGLOGE("CodeSign QuerySecurityEvent replyEvents empty");
        return FAILED;
    }
    resStr = replyEvents[0].GetContent();
    return SUCCESS;
}

ErrCode DataCollectManagerService::QueryAllClientsInfo(std::string &resStr)
{
    SGLOGI("enter DataCollectManagerService QueryAllClientsInfo");
    AccessToken::AccessTokenID callerToken = IPCSkeleton::GetCallingTokenID();
    int32_t code = IsCallerHasPublicPermissions(callerToken, {QUERY_AUDIT_EVENT_PERMISSION});
    if (code != SUCCESS) {
        return code;
    }
    XCollie_Utils xcollie("SGIPC_QueryAllClientsInfo", XCOLLIE_FLAG);
    std::map<std::string, std::shared_ptr<AcquireDataSubscribeManager::ClientSession>> clientSessionMap =
        AcquireDataSubscribeManager::GetInstance().GetAuditClientSessionMap();
    nlohmann::json resultObj = nlohmann::json::array();
    for (const auto&[key, session] : clientSessionMap) {
        nlohmann::json item;
        if (session->eventGroup != "auditGroup") {
            continue;
        }
        item["procName"] = session->procName;
        item["pid"] = static_cast<int64_t>(session->pid);
        item["uid"] = session->uid;
        resultObj.push_back(item);
    }

    resStr = resultObj.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
    return SUCCESS;
}

}
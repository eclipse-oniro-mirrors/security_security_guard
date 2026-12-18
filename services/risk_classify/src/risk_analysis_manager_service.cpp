/*
 * Copyright (c) 2022 Huawei Device Co., Ltd.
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

#include "risk_analysis_manager_service.h"

#include <atomic>
#include <memory>
#include <thread>
#include <cinttypes>

#include "accesstoken_kit.h"
#include "tokenid_kit.h"
#include "ipc_skeleton.h"
#include "cJSON.h"
#include "ffrt.h"

#include "bigdata.h"
#include "database_manager.h"
#include "errors.h"
#include "model_manager.h"
#include "event_group_config.h"
#include "risk_analysis_define.h"
#include "risk_analysis_manager_callback_proxy.h"
#include "security_guard_define.h"
#include "security_guard_log.h"
#include "security_guard_utils.h"
#include "system_ability_definition.h"
#include "ffrt.h"
#include "config_manager.h"
#include "store_define.h"
#include "detect_plugin_manager.h"

namespace OHOS::Security::SecurityGuard {
REGISTER_SYSTEM_ABILITY_BY_ID(RiskAnalysisManagerService, RISK_ANALYSIS_MANAGER_SA_ID, true);

namespace {
    constexpr int32_t DELAY_TIME = 5000;
    // 回调超时兜底：需先于 SDK 侧 16s 本地超时（sg_classify_client.cpp 的 TIMEOUT_REPLY）触发，
    // 留 1s 余量保证超时空结果回调先于客户端本地超时送达，避免被其丢弃
    constexpr uint64_t TIMEOUT_CALLBACK_MS = 15000;
    constexpr const char* REQUEST_PERMISSION = "ohos.permission.securityguard.REQUEST_SECURITY_MODEL_RESULT";
    constexpr const char* QUERY_SECURITY_MODEL_RESULT_PERMISSION = "ohos.permission.QUERY_SECURITY_MODEL_RESULT";
    const std::vector<uint32_t> MODELIDS = {
        3001000000, 3001000001, 3001000002, 3001000005, 3001000006, 3001000007, 3001000009, 3001000011
    };
    const std::unordered_map<std::string, std::vector<std::string>> g_apiPermissionsMap {
        {"RequestSecurityModelResult", {REQUEST_PERMISSION, QUERY_SECURITY_MODEL_RESULT_PERMISSION}},
        {"StartSecurityModel", {QUERY_SECURITY_MODEL_RESULT_PERMISSION}},
    };
    typedef bool (*InitAllConfigFunc)();

    // 单次请求的异步上下文：分析完成与超时回调并发竞争，先到者生效（reported 原子防双发）
    struct ModelResultContext {
        std::atomic<bool> reported { false };
        std::string devId;
        uint32_t modelId { 0 };
        ClassifyEvent event {};
        sptr<IRiskAnalysisManagerCallback> proxy;
    };

    void CompleteModelResult(const std::shared_ptr<ModelResultContext> &context, std::string result)
    {
        if (context->reported.exchange(true)) {
            return;
        }
        context->event.status = result;
        BigData::ReportClassifyEvent(context->event);
        // 接口第三参为非 const 引用，按值传入保证可绑定
        context->proxy->ResponseSecurityModelResult(context->devId, context->modelId, result);
    }

    void PushRiskAnalysisTask(uint32_t modelId, const std::string &param,
        const std::shared_ptr<ModelResultContext> &context)
    {
        auto task = [modelId, param, context] {
            SGLOGD("modelId=%{public}u", modelId);
            std::string result;
            if (std::count(MODELIDS.begin(), MODELIDS.end(), modelId) == 0) {
                SGLOGE("model not support, no need to analyse, modelId=%{public}u", modelId);
                result = UNKNOWN_STATUS;
            } else {
                result = ModelManager::GetInstance().GetResult(modelId, param);
                SGLOGD("result is %{private}s", result.c_str());
            }
            CompleteModelResult(context, result);
        };
        ffrt::submit(task);
    }

    void OnModelResultTimeout(void *data)
    {
        // 超时以空结果回调，与原同步实现的超时语义一致；分析迟到时 CompleteModelResult 防双发
        auto *holder = static_cast<std::shared_ptr<ModelResultContext> *>(data);
        CompleteModelResult(*holder, "");
        delete holder;
    }

    void ScheduleModelResultTimeout(const std::shared_ptr<ModelResultContext> &context)
    {
        // ffrt 定时器超时兜底，不占用 ffrt worker 等待；一次性触发，无需取消（防双发由 reported 保证）。
        // C 接口仅接受 void*，堆上装箱一个 shared_ptr 拷贝（与 context 别名同一 ModelResultContext，
        // 保证到定时器触发前对象存活）；make_shared 无法别名既有对象，改用 make_unique 装箱，
        // 失败分支由 unique_ptr 自动释放，成功路径 release 移交所有权给定时器回调
        std::unique_ptr<std::shared_ptr<ModelResultContext>> holder =
            std::make_unique<std::shared_ptr<ModelResultContext>>(context);
        ffrt_timer_t timer = ffrt_timer_start(ffrt_qos_default, TIMEOUT_CALLBACK_MS, holder.get(),
            OnModelResultTimeout, false);
        if (timer == -1) {
            SGLOGE("ffrt_timer_start failed, result only from analysis completion");
            return;
        }
        holder.release();
    }
}

RiskAnalysisManagerService::RiskAnalysisManagerService(int32_t saId, bool runOnCreate)
    : SystemAbility(saId, runOnCreate)
{
    SGLOGW("%{public}s", __func__);
}

void RiskAnalysisManagerService::OnStart()
{
    SGLOGI("RiskAnalysisManagerService %{public}s", __func__);
    void *handle = dlopen("libsg_config_manager.z.so", RTLD_LAZY);
    if (handle == nullptr) {
        SGLOGE("dlopen error: %{public}s", dlerror());
    } else {
        auto func = (InitAllConfigFunc)dlsym(handle, "InitAllConfig");
        if (func != nullptr) {
            if (!func()) {
                SGLOGE("init all config failed");
            }
            SGLOGI("Call Init All Config");
        } else {
            SGLOGE("dlsym error: %{public}s", dlerror());
        }
        dlclose(handle);
    }
    ModelManager::GetInstance().Init();
    if (!Publish(this)) {
        SGLOGE("Publish error");
    }
    ffrt::submit([this] {
        ffrt::this_task::sleep_for(std::chrono::milliseconds(DELAY_TIME));
        const std::string fileName = SECURITY_GUARD_PLUGIN_CFG_PATH;
        DetectPluginManager::getInstance().LoadAllPlugins(fileName);
    });
}

void RiskAnalysisManagerService::OnStop()
{
    DetectPluginManager::getInstance().StopRetryTask();
}

int32_t RiskAnalysisManagerService::IsCallerHasApiPermission(const std::string &api)
{
    if (g_apiPermissionsMap.count(api) == 0) {
        SGLOGE("api not in map");
        return FAILED;
    }
    AccessToken::AccessTokenID callerToken = IPCSkeleton::GetCallingTokenID();
    if (std::any_of(g_apiPermissionsMap.at(api).cbegin(), g_apiPermissionsMap.at(api).cend(),
        [callerToken](const std::string &per) {
        int code = AccessToken::AccessTokenKit::VerifyAccessToken(callerToken, per);
        return code == AccessToken::PermissionState::PERMISSION_GRANTED;
    })) {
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
    SGLOGE("caller no permission");
    return NO_PERMISSION;
}

ErrCode RiskAnalysisManagerService::RequestSecurityModelResult(const std::string &devId, uint32_t modelId,
    const std::string &param, const sptr<IRemoteObject> &cb)
{
    SGLOGD("enter RiskAnalysisManagerService RequestSecurityModelResult");
    // 权限校验与调用方身份捕获必须在 IPC 线程完成；等待与回调移入 ffrt/定时器，不阻塞 IPC 线程。
    // 返回码语义为受理结果，最终结果与超时空结果经 ResponseSecurityModelResult 回调送达
    int32_t ret = IsCallerHasApiPermission("RequestSecurityModelResult");
    if (ret != SUCCESS) {
        SGLOGE("permission err");
        return ret;
    }
    auto proxy = iface_cast<IRiskAnalysisManagerCallback>(cb);
    if (proxy == nullptr) {
        return NULL_OBJECT;
    }
    auto context = std::make_shared<ModelResultContext>();
    context->devId = devId;
    context->modelId = modelId;
    context->event.pid = IPCSkeleton::GetCallingPid();
    context->event.time = SecurityGuardUtils::GetDate();
    context->proxy = proxy;
    PushRiskAnalysisTask(modelId, param, context);
    ScheduleModelResultTimeout(context);
    return SUCCESS;
}

ErrCode RiskAnalysisManagerService::StartSecurityModel(uint32_t modelId, const std::string &param)
{
    SGLOGI("enter RiskAnalysisManagerService StartSecurityModel");
    int32_t ret = IsCallerHasApiPermission("StartSecurityModel");
    if (ret != SUCCESS) {
        return ret;
    }
    return ModelManager::GetInstance().StartSecurityModel(modelId, param);
}

void RiskAnalysisManagerService::OnAddSystemAbility(int32_t systemAbilityId, const std::string& deviceId)
{
    SGLOGI("OnAddSystemAbility, systemAbilityId=%{public}d", systemAbilityId);
}

void RiskAnalysisManagerService::OnRemoveSystemAbility(int32_t systemAbilityId, const std::string& deviceId)
{
    SGLOGW("OnRemoveSystemAbility, systemAbilityId=%{public}d", systemAbilityId);
}
}

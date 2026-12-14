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

#include "napi_block_framework.h"
#include <cinttypes>
#include <memory>
#include <vector>

#include "security_guard_napi.h"
#include "ffrt.h"
#include "security_guard_log.h"
#include "security_guard_sdk_adaptor.h"
#include "security_guard_define.h"

using namespace OHOS::Security::SecurityGuard;

// 未开启 SECURITY_GUARD_AUTH_EVENT_ENABLE 时, createAuthProvider/destroyAuthProvider 返回 801
#ifndef SECURITY_GUARD_AUTH_EVENT_ENABLE
napi_value OHOS::Security::SecurityGuard::NapiCreateAuthProvider(napi_env env, napi_callback_info info)
{
    napi_throw(env, GenerateBusinessError(env, API_SUPPORT_ERROR));
    return nullptr;
}

napi_value OHOS::Security::SecurityGuard::NapiDestroyAuthProvider(napi_env env, napi_callback_info info)
{
    napi_throw(env, GenerateBusinessError(env, API_SUPPORT_ERROR));
    return nullptr;
}
#else


namespace OHOS::Security::SecurityGuard {
bool ParseServiceId(napi_env env, napi_value jsVal, std::string &serviceId);
void NapiAuthProviderFinalize(napi_env env, void *data, void *hint);
} // namespace OHOS::Security::SecurityGuard

namespace {
constexpr int NAPI_CREATE_PROVIDER_ARGS_CNT = 2;
constexpr int NAPI_DESTROY_PROVIDER_ARGS_CNT = 1;
constexpr int NAPI_REQUEST_AUTH_RESULT_ARGS_CNT = 1;
constexpr int SERVICE_ID_MAX_LEN = 256;
constexpr const char* PROVIDER_CALLBACK_NAME = "onClientStatusChanged";

napi_value NapiCreateInt32(napi_env env, int32_t value)
{
    napi_value result = nullptr;
    napi_status status = napi_create_int32(env, value, &result);
    if (status != napi_ok || result == nullptr) {
        SGLOGE("failed to create napi value of int32 type.");
    }
    return result;
}

napi_value NapiCreateInt64(napi_env env, int64_t value)
{
    napi_value result = nullptr;
    napi_status status = napi_create_int64(env, value, &result);
    if (status != napi_ok || result == nullptr) {
        SGLOGE("failed to create napi value of int64 type.");
    }
    return result;
}

napi_value NapiCreateString(napi_env env, const std::string &value)
{
    napi_value result = nullptr;
    napi_status status = napi_create_string_utf8(env, value.c_str(), NAPI_AUTO_LENGTH, &result);
    if (status != napi_ok || result == nullptr) {
        SGLOGE("failed to create napi value of string type.");
    }
    return result;
}

napi_value NapiCreateObject(napi_env env)
{
    napi_value result = nullptr;
    napi_status status = napi_create_object(env, &result);
    if (status != napi_ok || result == nullptr) {
        SGLOGE("failed to create napi value of object type.");
    }
    return result;
}

napi_value WrapVoidToJS(napi_env env)
{
    napi_value result = nullptr;
    NAPI_CALL(env, napi_get_null(env, &result));
    return result;
}

// Provider 接口错误码归一化: 不在 g_errorStringMap 中的统一归入 AUTH_PROVIDER_INTERNAL_ERROR
int32_t NormalizeProviderError(int32_t code)
{
    int32_t jsErrCode = ConvertToJsErrCode(code);
    if (jsErrCode == JS_ERR_SYS_ERR) {
        return AUTH_PROVIDER_INTERNAL_ERROR;
    }
    return code;
}

bool ParseString(napi_env env, napi_value object, const std::string &key, std::string &value, uint32_t maxLen)
{
    bool hasProperty = false;
    napi_has_named_property(env, object, key.c_str(), &hasProperty);
    if (!hasProperty) {
        SGLOGE("no such param %{public}s", key.c_str());
        napi_throw(env, GenerateBusinessError(env, BAD_PARAM));
        return false;
    }
    napi_value result = nullptr;
    napi_get_named_property(env, object, key.c_str(), &result);
    if (result == nullptr) {
        napi_throw(env, GenerateBusinessError(env, BAD_PARAM));
        return false;
    }
    napi_valuetype type;
    napi_typeof(env, result, &type);
    if (type != napi_string) {
        napi_throw(env, GenerateBusinessError(env, BAD_PARAM));
        return false;
    }
    size_t size = 0;
    napi_get_value_string_utf8(env, result, nullptr, 0, &size);
    if (size > maxLen) {
        napi_throw(env, GenerateBusinessError(env, BAD_PARAM));
        return false;
    }
    std::vector<char> buf(size + 1, '\0');
    napi_get_value_string_utf8(env, result, buf.data(), size + 1, &size);
    value = std::string{buf.data()};
    return true;
}

bool ParseInt64(napi_env env, napi_value object, const std::string &key, int64_t &value)
{
    bool hasProperty = false;
    napi_has_named_property(env, object, key.c_str(), &hasProperty);
    if (!hasProperty) {
        napi_throw(env, GenerateBusinessError(env, BAD_PARAM));
        return false;
    }
    napi_value result = nullptr;
    napi_get_named_property(env, object, key.c_str(), &result);
    if (result == nullptr) {
        napi_throw(env, GenerateBusinessError(env, BAD_PARAM));
        return false;
    }
    napi_valuetype type;
    napi_typeof(env, result, &type);
    if (type != napi_number) {
        napi_throw(env, GenerateBusinessError(env, BAD_PARAM));
        return false;
    }
    napi_get_value_int64(env, result, &value);
    return true;
}

bool ParseInt32(napi_env env, napi_value object, const std::string &key, int32_t &value)
{
    bool hasProperty = false;
    napi_has_named_property(env, object, key.c_str(), &hasProperty);
    if (!hasProperty) {
        napi_throw(env, GenerateBusinessError(env, BAD_PARAM));
        return false;
    }
    napi_value result = nullptr;
    napi_get_named_property(env, object, key.c_str(), &result);
    if (result == nullptr) {
        napi_throw(env, GenerateBusinessError(env, BAD_PARAM));
        return false;
    }
    napi_valuetype type;
    napi_typeof(env, result, &type);
    if (type != napi_number) {
        napi_throw(env, GenerateBusinessError(env, BAD_PARAM));
        return false;
    }
    napi_get_value_int32(env, result, &value);
    return true;
}

bool ParseOneClientStatus(napi_env env, napi_value item, AuthClientStatus &status)
{
    std::string clientId;
    if (!ParseString(env, item, "clientId", clientId, AUTH_CLIENT_ID_MAX_LEN)) {
        return false;
    }
    // isDegraded 为必填字段，对齐 .d.ts 定义
    bool hasDegrader = false;
    napi_has_named_property(env, item, "isDegraded", &hasDegrader);
    if (!hasDegrader) {
        SGLOGE("isDegraded is required");
        napi_throw(env, GenerateBusinessError(env, BAD_PARAM));
        return false;
    }
    napi_value degVal = nullptr;
    napi_get_named_property(env, item, "isDegraded", &degVal);
    if (degVal == nullptr) {
        napi_throw(env, GenerateBusinessError(env, BAD_PARAM));
        return false;
    }
    napi_valuetype degType;
    napi_typeof(env, degVal, &degType);
    if (degType != napi_boolean) {
        napi_throw(env, GenerateBusinessError(env, BAD_PARAM));
        return false;
    }
    bool isDegrader = false;
    napi_get_value_bool(env, degVal, &isDegrader);
    status.SetDegraded(isDegrader);
    status.SetClientId(clientId);
    return true;
}

void ParseClientStatusArray(napi_env env, napi_value statusArr, AuthEventInfo &info)
{
    bool isArray = false;
    napi_is_array(env, statusArr, &isArray);
    if (!isArray) {
        return;
    }
    std::vector<AuthClientStatus> statusList;
    uint32_t length = 0;
    napi_get_array_length(env, statusArr, &length);
    for (uint32_t i = 0; i < length; ++i) {
        napi_value item = nullptr;
        napi_get_element(env, statusArr, i, &item);
        if (item == nullptr) {
            continue;
        }
        AuthClientStatus status;
        if (ParseOneClientStatus(env, item, status)) {
            statusList.push_back(status);
        }
    }
    info.SetClientStatus(statusList);
}

bool ParseAuthEventInfo(napi_env env, napi_value jsObj, AuthEventInfo &info)
{
    napi_valuetype type = napi_undefined;
    napi_typeof(env, jsObj, &type);
    if (type != napi_object) {
        napi_throw(env, GenerateBusinessError(env, BAD_PARAM));
        return false;
    }
    int64_t eventId = 0;
    if (!ParseInt64(env, jsObj, "eventId", eventId)) {
        return false;
    }
    info.SetEventId(eventId);
    // version/content/clientId 上限与 SA 侧 ReadFromParcel 共用 security_guard_define.h 常量
    // （闭区间：等于上限受理、超上限拒绝），勿改回局部魔法数（kit 层同款收敛）
    std::string version;
    if (!ParseString(env, jsObj, "version", version, AUTH_EVENT_VERSION_MAX_LEN)) {
        return false;
    }
    info.SetVersion(version);
    std::string content;
    if (!ParseString(env, jsObj, "content", content, AUTH_EVENT_CONTENT_MAX_LEN)) {
        return false;
    }
    info.SetContent(content);
    bool hasClientStatus = false;
    napi_has_named_property(env, jsObj, "clientStatus", &hasClientStatus);
    if (hasClientStatus) {
        napi_value statusArr = nullptr;
        napi_get_named_property(env, jsObj, "clientStatus", &statusArr);
        if (statusArr != nullptr) {
            ParseClientStatusArray(env, statusArr, info);
        }
    }
    return true;
}

napi_value WrapAuthResult(napi_env env, const AuthResult &result)
{
    napi_value jsResult = NapiCreateObject(env);
    napi_value strategy = NapiCreateInt32(env, static_cast<int32_t>(result.GetMergedAuthStrategy()));
    napi_set_named_property(env, jsResult, "mergedAuthStrategy", strategy);

    auto clientResults = result.GetClientAuthResult();
    napi_value jsArray = nullptr;
    napi_create_array_with_length(env, clientResults.size(), &jsArray);
    for (size_t i = 0; i < clientResults.size(); ++i) {
        napi_value jsItem = NapiCreateObject(env);
        napi_value clientId = NapiCreateString(env, clientResults[i].GetClientId());
        napi_value authStrategy = NapiCreateInt32(env, static_cast<int32_t>(clientResults[i].GetAuthStrategy()));
        napi_set_named_property(env, jsItem, "clientId", clientId);
        napi_set_named_property(env, jsItem, "authStrategy", authStrategy);
        napi_set_element(env, jsArray, i, jsItem);
    }
    napi_set_named_property(env, jsResult, "clientAuthResult", jsArray);
    return jsResult;
}

// 构建 AuthClientInfo[] JS 数组
napi_value BuildClientInfoArray(napi_env env, const std::vector<AuthClientInfo> &clientsInfo)
{
    napi_value jsArray = nullptr;
    napi_create_array_with_length(env, clientsInfo.size(), &jsArray);
    for (size_t i = 0; i < clientsInfo.size(); ++i) {
        napi_value jsItem = NapiCreateObject(env);
        napi_set_named_property(env, jsItem, "clientId", NapiCreateString(env, clientsInfo[i].GetClientId()));
        napi_set_named_property(env, jsItem, "bundleName", NapiCreateString(env, clientsInfo[i].GetBundleName()));
        napi_set_named_property(env, jsItem, "defaultTimeoutStrategy",
            NapiCreateInt32(env, static_cast<int32_t>(clientsInfo[i].GetDefaultTimeoutStrategy())));
        napi_set_named_property(env, jsItem, "defaultTimeoutMs",
            NapiCreateInt32(env, clientsInfo[i].GetDefaultTimeoutMs()));
        auto events = clientsInfo[i].GetSubscribedEvents();
        napi_value jsEvents = nullptr;
        napi_create_array_with_length(env, events.size(), &jsEvents);
        for (size_t j = 0; j < events.size(); ++j) {
            napi_set_element(env, jsEvents, j, NapiCreateInt64(env, events[j]));
        }
        napi_set_named_property(env, jsItem, "subscribedEvents", jsEvents);
        napi_set_element(env, jsArray, i, jsItem);
    }
    return jsArray;
}

// tsfn CallJs:在JS主线程执行，构建ClientInfo 数组并回调JS函数
void OnClientStatusChangedTsfnCall(napi_env env, napi_value jsCb, void *context, void *data)
{
    if (env == nullptr || jsCb == nullptr || data == nullptr) {
        if (data != nullptr) {
            delete static_cast<std::vector<AuthClientInfo> *>(data);
        }
        return;
    }

    napi_handle_scope scope = nullptr;
    napi_open_handle_scope(env, &scope);
    auto *info = static_cast<std::vector<AuthClientInfo> *>(data);

    napi_value jsArray = BuildClientInfoArray(env, *info);
    napi_value undefined = nullptr;
    napi_get_undefined(env, &undefined);
    napi_value returnVal = nullptr;
    napi_call_function(env, undefined, jsCb, 1, &jsArray, &returnVal);
    napi_close_handle_scope(env, scope);
    delete info;
}

// 创建 OnClientStatusChanged 专用 tsfn
bool CreateStatusTsfn(napi_env env, napi_ref callbackRef, napi_threadsafe_function &tsfn)
{
    napi_value callbackFunc = nullptr;
    napi_get_reference_value(env, callbackRef, &callbackFunc);
    napi_value resourceName = nullptr;
    napi_create_string_utf8(env, "OnClientStatusChanged", NAPI_AUTO_LENGTH, &resourceName);
    napi_status status = napi_create_threadsafe_function(env, callbackFunc, nullptr, resourceName,
        0, 1, nullptr, nullptr, nullptr, OnClientStatusChangedTsfnCall, &tsfn);
    if (status != napi_ok || tsfn == nullptr) {
        SGLOGE("create status tsfn fail, status=%{public}d", static_cast<int32_t>(status));
        return false;
    }
    return true;
}

// SA 回调 通过 tsfn 投递 ClientInfo 列表 到JS 主线程
// tsfn 生命周期 由 NapiAuthProvider 管理：destroy/finalize 时 napi_tsfn_release 排空队列，
// 已入队事件由 CallJs 逐条消费并释放；勿改用 abort——会丢弃未消费条目且其 data 无渠道回收（泄露）
void OnClientStatusChangedCallback(napi_threadsafe_function tsfn, const std::vector<AuthClientInfo> &clientsInfo)
{
    if (tsfn == nullptr) {
        return;
    }
    auto *info = new (std::nothrow)std::vector<AuthClientInfo>(clientsInfo);
    if (info == nullptr) {
        SGLOGE("alloc clients info fail, drop OnClientStatusChanged");
        return;
    }

    napi_status status = napi_call_threadsafe_function(tsfn, info, napi_tsfn_nonblocking);
    if (status != napi_ok) {
        SGLOGW("napi_call_threadsafe_function fail, status = %{public}d", static_cast<int32_t>(status));
        delete info;
    }
}
}

namespace OHOS::Security::SecurityGuard {

// Callback析构 ：SA崩溃时 callbackSerive 析构 --> callback_ 析构 --> guard 析构
CallbackGuard::~CallbackGuard()
{
    if (ctx == nullptr) {
        return;
    }
    bool expected = false;
    if (!called.compare_exchange_strong(expected, true)) {
        return; // 已被CallJs消费，正常路径
    }
    SGLOGW("SA died before callback, reject Promise via tsfn guard");
    ctx->ret = AUTH_PROVIDER_INTERNAL_ERROR;
    napi_call_threadsafe_function(ctx->tsfn, nullptr, napi_tsfn_nonblocking);
}

// SA回调通过tsfn投递到Js主线程
// data != nullptr: SA 正常回调，resolve Promise
// data == nullptr: SA 崩溃或受理失败，reject Promise
void OnAuthResultTsfnJsCall(napi_env env, napi_value jsCb, void *context, void *data)
{
    auto *ctx = static_cast<RequestAuthResultContext *>(context);
    if (ctx == nullptr) {
        return;
    }

    // 标记guard已经消费，阻止CallbackGuard 析构时重复 reject
    ctx->guard->called.store(true, std::memory_order_release);
    auto *result = static_cast<AuthResult *>(data);
    if (result != nullptr) {
        SGLOGI("resolve promise, mergedStrategy=%{public}d",
            static_cast<int32_t>(result->GetMergedAuthStrategy()));
        napi_value jsResult = WrapAuthResult(env, *result);
        napi_resolve_deferred(env, ctx->deferred, jsResult);
        delete result;
    } else {
        SGLOGI("reject promise, ret=%{public}d", ctx->ret);
        napi_value error = GenerateBusinessError(env, NormalizeProviderError(ctx->ret));
        napi_reject_deferred(env, ctx->deferred, error);
    }
    napi_release_threadsafe_function(ctx->tsfn, napi_tsfn_abort);
    delete ctx;
}

// SA 聚合完成后回调 → 通过 tsfn 投递 AuthResult 到 JS 主线程
void OnAuthResultCallback(RequestAuthResultContext *context, const AuthResult &authResult)
{
    if (context == nullptr) {
        return;
    }
    SGLOGI("SA callback received, mergedStrategy=%{public}d",
        static_cast<int32_t>(authResult.GetMergedAuthStrategy()));
    auto *result = new (std::nothrow) AuthResult(authResult);
    if (result == nullptr) {
        SGLOGE("alloc AuthResult fail, drop result (guard will reject via tsfn)");
        // guard 析构时通过 tsfn reject
        return;
    }
    napi_call_threadsafe_function(context->tsfn, result, napi_tsfn_nonblocking);
}

// 校验 createAuthProvider 入参并提取 serviceId + callback
bool ParseCreateProviderParams(napi_env env, napi_callback_info info,
    napi_value *argv, std::string &serviceId, napi_ref &callbackRef)
{
    size_t argc = NAPI_CREATE_PROVIDER_ARGS_CNT;
    napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr);
    if (argc != NAPI_CREATE_PROVIDER_ARGS_CNT) {
        napi_throw(env, GenerateBusinessError(env, BAD_PARAM));
        return false;
    }
    napi_valuetype callbackType;
    napi_typeof(env, argv[0], &callbackType);
    if (callbackType != napi_object) {
        napi_throw(env, GenerateBusinessError(env, BAD_PARAM));
        return false;
    }
    if (!ParseServiceId(env, argv[1], serviceId)) {
        return false;
    }
    napi_value callbackMethod = nullptr;
    napi_get_named_property(env, argv[0], PROVIDER_CALLBACK_NAME, &callbackMethod);
    if (callbackMethod == nullptr) {
        napi_throw(env, GenerateBusinessError(env, BAD_PARAM));
        return false;
    }
    napi_valuetype methodType;
    napi_typeof(env, callbackMethod, &methodType);
    if (methodType != napi_function) {
        napi_throw(env, GenerateBusinessError(env, BAD_PARAM));
        return false;
    }
    // 引用方法函数本身，而非整个callback对象
    napi_create_reference(env, callbackMethod, 1, &callbackRef);
    return true;
}

// 从 JS 对象解出 NapiAuthProvider：先校验对象类型，unwrap 后校验 magic，
// 拒绝同进程其他 native 模块 wrap 的对象（跨模块类型混淆）
// 失败时已抛 BAD_PARAM，nativeProvider 恒为 nullptr
bool UnwrapAuthProvider(napi_env env, napi_value jsObj, NapiAuthProvider *&nativeProvider)
{
    nativeProvider = nullptr;
    napi_valuetype type = napi_undefined;
    napi_typeof(env, jsObj, &type);
    if (type != napi_object) {
        SGLOGE("unwrap provider fail, not an object");
        napi_throw(env, GenerateBusinessError(env, BAD_PARAM));
        return false;
    }
    napi_unwrap(env, jsObj, reinterpret_cast<void **>(&nativeProvider));
    if (nativeProvider == nullptr) {
        SGLOGE("unwrap provider fail, no native data");
        napi_throw(env, GenerateBusinessError(env, BAD_PARAM));
        return false;
    }
    if (nativeProvider->magic != NAPI_AUTH_PROVIDER_MAGIC) {
        // native 数据不属于本模块，禁止按 NapiAuthProvider 解引用
        SGLOGE("unwrap provider fail, magic mismatch");
        napi_throw(env, GenerateBusinessError(env, BAD_PARAM));
        nativeProvider = nullptr;
        return false;
    }
    return true;
}

// 解析 RequestAuthResult 入参并创建上下文
RequestAuthResultContext *CreateAuthResultContext(napi_env env, napi_callback_info info)
{
    size_t argc = NAPI_REQUEST_AUTH_RESULT_ARGS_CNT;
    napi_value argv[NAPI_REQUEST_AUTH_RESULT_ARGS_CNT] = {nullptr};
    napi_value thisVar = nullptr;
    napi_get_cb_info(env, info, &argc, argv, &thisVar, nullptr);
    if (argc != NAPI_REQUEST_AUTH_RESULT_ARGS_CNT) {
        napi_throw(env, GenerateBusinessError(env, BAD_PARAM));
        return nullptr;
    }
    NapiAuthProvider *provider = nullptr;
    // thisVar 可经 Function.prototype.call 绑定为任意对象（含其他模块的 wrapper），须鉴别后才能解引用
    if (!UnwrapAuthProvider(env, thisVar, provider)) {
        return nullptr;
    }
    if (provider->provider == nullptr) {
        napi_throw(env, GenerateBusinessError(env, BAD_PARAM));
        return nullptr;
    }
    AuthEventInfo eventInfo;
    if (!ParseAuthEventInfo(env, argv[0], eventInfo)) {
        return nullptr;
    }
    auto *context = new (std::nothrow) RequestAuthResultContext();
    if (context == nullptr) {
        napi_throw(env, GenerateBusinessError(env, AUTH_PROVIDER_INTERNAL_ERROR));
        return nullptr;
    }
    context->eventInfo = eventInfo;
    context->provider = provider->provider;
    // kit 内部自建 callbackService 并 promise/future 同步等待，NAPI 层无需创建回调对象
    return context;
}

// 创建 RequestAuthResult 异步工作并返回 Promise
napi_value CreateRequestAuthResultPromise(napi_env env, napi_callback_info info)
{
    auto *context = CreateAuthResultContext(env, info);
    if (context == nullptr) {
        return nullptr;
    }
    napi_value promise = nullptr;
    if (napi_create_promise(env, &context->deferred, &promise) != napi_ok) {
        delete context;
        napi_throw(env, GenerateBusinessError(env, AUTH_PROVIDER_INTERNAL_ERROR));
        return nullptr;
    }
    // 创建 tsfn:SA回调在IPC线程投递 AuthResult 到 JS 主线程
    napi_value resourceName = NapiCreateString(env, "NapiRequestAuthResultTsfn");
    if (napi_create_threadsafe_function(env, nullptr, nullptr, resourceName,
            0, 1, nullptr, nullptr, context, OnAuthResultTsfnJsCall, &context->tsfn) != napi_ok) {
        delete context;
        napi_throw(env, GenerateBusinessError(env, AUTH_PROVIDER_INTERNAL_ERROR));
        return nullptr;
    }

    auto guard = context->guard;
    guard->ctx = context;
    context->ret = SecurityGuardSdkAdaptor::RequestAuthResult(context->provider, context->eventInfo,
        [context](const AuthResult &authResult) {
            OnAuthResultCallback(context, authResult);
        });
    if (context->ret != SUCCESS) {
        SGLOGI("RequestAuthResult reject, ret=%{public}d", context->ret);
        // SA拒绝请求：标记 guard 已经消费，通过 tsfn 投递 reject 到JS主线程
        guard->called.store(true, std::memory_order_release);
        napi_call_threadsafe_function(context->tsfn, nullptr, napi_tsfn_nonblocking);
    }
    return promise;
}

napi_value NapiRequestAuthResult(napi_env env, napi_callback_info info)
{
    return CreateRequestAuthResultPromise(env, info);
}

// NapiAuthProvider 统一回收：先 DeleteProvider 注销 SA 回调（其捕获了 statusTsfn），
// 再释放 tsfn/ref，最后释放对象本身；调用后 nativeProvider 不可再访问
void ReleaseNapiProvider(napi_env env, NapiAuthProvider *nativeProvider)
{
    if (nativeProvider == nullptr) {
        return;
    }
    if (nativeProvider->provider != nullptr) {
        // 回收场景无法向 JS 抛 BusinessError，忽略错误码；DeleteProvider 内部已保证本地资源被清理
        (void)nativeProvider->provider->DeleteProvider();
        nativeProvider->provider = nullptr;
    }
    // release 排空：已入队事件仍会被 CallJs 消费并自释放，tsfn 排空后才销毁
    if (nativeProvider->statusTsfn != nullptr) {
        napi_release_threadsafe_function(nativeProvider->statusTsfn, napi_tsfn_release);
        nativeProvider->statusTsfn = nullptr;
    }
    if (nativeProvider->callbackRef != nullptr) {
        napi_delete_reference(env, nativeProvider->callbackRef);
        nativeProvider->callbackRef = nullptr;
    }
    delete nativeProvider;
}

// 创建 JS Provider 对象并 wrap 绑定 native 数据；wrap 失败时已通过 ReleaseNapiProvider 回收
bool WrapProviderToJsObject(napi_env env, NapiAuthProvider *nativeProvider, napi_value &jsObj)
{
    jsObj = NapiCreateObject(env);
    napi_property_descriptor desc[] = {
        DECLARE_NAPI_FUNCTION("requestAuthResult", NapiRequestAuthResult),
    };
    napi_define_properties(env, jsObj, sizeof(desc) / sizeof(desc[0]), desc);
    napi_status wrapStatus = napi_wrap(env, jsObj, nativeProvider, NapiAuthProviderFinalize, nullptr, nullptr);
    if (wrapStatus != napi_ok) {
        SGLOGE("napi_wrap fail, status=%{public}d", static_cast<int32_t>(wrapStatus));
        // wrap 失败时 finalize 不会被触发，需手动回收全部 native 资源
        ReleaseNapiProvider(env, nativeProvider);
        return false;
    }
    return true;
}

napi_value NapiCreateAuthProvider(napi_env env, napi_callback_info info)
{
    napi_value argv[NAPI_CREATE_PROVIDER_ARGS_CNT] = {nullptr};
    std::string serviceId;
    napi_ref callbackRef = nullptr;
    if (!ParseCreateProviderParams(env, info, argv, serviceId, callbackRef)) {
        return nullptr;
    }
    auto *nativeProvider = new (std::nothrow) NapiAuthProvider();
    if (nativeProvider == nullptr) {
        if (callbackRef != nullptr) { napi_delete_reference(env, callbackRef); }
        napi_throw(env, GenerateBusinessError(env, AUTH_PROVIDER_INTERNAL_ERROR));
        return nullptr;
    }
    nativeProvider->magic = NAPI_AUTH_PROVIDER_MAGIC;
    nativeProvider->env = env;
    nativeProvider->callbackRef = callbackRef;
    if (!CreateStatusTsfn(env, callbackRef, nativeProvider->statusTsfn)) {
        ReleaseNapiProvider(env, nativeProvider);
        napi_throw(env, GenerateBusinessError(env, AUTH_PROVIDER_INTERNAL_ERROR));
        return nullptr;
    }

    AuthProviderCallback callback = [tsfn = nativeProvider->statusTsfn](
        const std::vector<AuthClientInfo> &clientsInfo) {
        OnClientStatusChangedCallback(tsfn, clientsInfo);
    };
    std::shared_ptr<AuthProviderSubscribeClient> provider = nullptr;
    int32_t ret = SecurityGuardSdkAdaptor::CreateProvider(callback, serviceId, provider);
    if (ret != SUCCESS || provider == nullptr) {
        ReleaseNapiProvider(env, nativeProvider);
        napi_throw(env, GenerateBusinessError(env, NormalizeProviderError(ret)));
        return nullptr;
    }
    nativeProvider->provider = provider;
    napi_value jsObj = nullptr;
    if (!WrapProviderToJsObject(env, nativeProvider, jsObj)) {
        napi_throw(env, GenerateBusinessError(env, AUTH_PROVIDER_INTERNAL_ERROR));
        return nullptr;
    }
    SGLOGI("createAuthProvider success, serviceId=%{public}s", serviceId.c_str());
    return jsObj;
}

bool ParseServiceId(napi_env env, napi_value jsVal, std::string &serviceId)
{
    napi_valuetype type = napi_undefined;
    napi_typeof(env, jsVal, &type);
    if (type != napi_string) {
        napi_throw(env, GenerateBusinessError(env, BAD_PARAM));
        return false;
    }
    size_t size = 0;
    napi_get_value_string_utf8(env, jsVal, nullptr, 0, &size);
    if (size > SERVICE_ID_MAX_LEN) {
        napi_throw(env, GenerateBusinessError(env, BAD_PARAM));
        return false;
    }
    std::vector<char> buf(size + 1, '\0');
    napi_get_value_string_utf8(env, jsVal, buf.data(), size + 1, &size);
    serviceId = std::string{buf.data()};
    return true;
}

void NapiAuthProviderFinalize(napi_env env, void *data, void *hint)
{
    ReleaseNapiProvider(env, static_cast<NapiAuthProvider *>(data));
}

napi_value NapiDestroyAuthProvider(napi_env env, napi_callback_info info)
{
    size_t argc = NAPI_DESTROY_PROVIDER_ARGS_CNT;
    napi_value argv[NAPI_DESTROY_PROVIDER_ARGS_CNT] = {nullptr};
    napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr);
    if (argc != NAPI_DESTROY_PROVIDER_ARGS_CNT) {
        napi_throw(env, GenerateBusinessError(env, BAD_PARAM));
        return nullptr;
    }
    NapiAuthProvider *nativeProvider = nullptr;
    // 入参校验在权限校验之前：非对象/未 wrap/跨模块 wrapper(magic 不符)统一抛 401，
    // 与 requestAuthResult 入口共用 UnwrapAuthProvider 鉴别
    if (!UnwrapAuthProvider(env, argv[0], nativeProvider)) {
        return nullptr;
    }
    int32_t destroyCode = SUCCESS;
    if (nativeProvider->provider != nullptr) {
        // 透传 SA 侧 Destroy() 的错误码(201/202/27000001)
        destroyCode = nativeProvider->provider->DeleteProvider();
        nativeProvider->provider = nullptr;
    }
    // release 排空：destroy 前已入队的事件会在 destroy 返回后投递一次再销毁 tsfn，数据不丢不泄
    if (nativeProvider->statusTsfn != nullptr) {
        napi_release_threadsafe_function(nativeProvider->statusTsfn, napi_tsfn_release);
        nativeProvider->statusTsfn = nullptr;
    }
    if (nativeProvider->callbackRef != nullptr) {
        napi_delete_reference(env, nativeProvider->callbackRef);
        nativeProvider->callbackRef = nullptr;
    }
    // remove_wrap 摘除 wrap 后 GC 不再触发 finalize（Node-API 语义），须在此取回并释放对象本体，
    // 否则 create/destroy 循环按调用次数线性泄露；此刻结构内资源已全部置空，
    // tsfn 排空与 SA 回调（按值捕获 tsfn）均不引用本结构，delete 无销毁竞态
    void *nativeData = nullptr;
    if (napi_remove_wrap(env, argv[0], &nativeData) == napi_ok) {
        delete static_cast<NapiAuthProvider *>(nativeData);
    } else {
        // 引擎异常兜底：wrap 未摘除时 finalize 仍会在 GC 时释放
        SGLOGE("napi_remove_wrap fail, leave provider to finalize");
    }
    if (destroyCode != SUCCESS) {
        // 权限/系统应用/内部错误经 g_errorStringMap 映射后抛出
        int32_t jsErr = NormalizeProviderError(destroyCode);
        SGLOGE("destroyAuthProvider failed, code=%{public}d, jsErr=%{public}d", destroyCode, jsErr);
        napi_throw(env, GenerateBusinessError(env, jsErr));
        return nullptr;
    }
    SGLOGI("destroyAuthProvider success");
    return WrapVoidToJS(env);
}
} // namespace OHOS::Security::SecurityGuard
#endif // SECURITY_GUARD_AUTH_EVENT_ENABLE

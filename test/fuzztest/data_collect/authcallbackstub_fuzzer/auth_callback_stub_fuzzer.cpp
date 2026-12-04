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

#include <fuzzer/FuzzedDataProvider.h>
#include <memory>
#include <string>

#include "auth_callback_stub_fuzzer.h"

#define private public
#define protected public
#include "auth_client_info.h"
#include "auth_event.h"
#include "auth_event_callback_stub.h"
#include "auth_provider_callback_stub.h"
#include "auth_result.h"
#include "auth_result_callback_stub.h"
#include "message_parcel.h"
#include "security_guard_define.h"
#undef private
#undef protected

#ifdef SECURITY_GUARD_AUTH_EVENT_ENABLE
using namespace OHOS;
using namespace OHOS::Security;
using namespace OHOS::Security::SecurityGuard;

namespace {
class FuzzEventCallbackStub : public AuthEventCallbackStub {
public:
    int32_t OnAuthEvent(const AuthEvent &event, int64_t seqnum) override { return SUCCESS; }
};

class FuzzProviderCallbackStub : public AuthProviderCallbackStub {
public:
    int32_t OnClientStatusChanged(const std::vector<AuthClientInfo> &clientsInfo) override { return SUCCESS; }
};

class FuzzResultCallbackStub : public AuthResultCallbackStub {
public:
    int32_t OnAuthResult(const AuthResult &result) override { return SUCCESS; }
};
}

bool AuthCallbackStubFuzzTest(const uint8_t *data, size_t size)
{
    if (size == 0) {
        return true;
    }
    FuzzedDataProvider fdp(data, size);
    uint32_t code = fdp.ConsumeIntegral<uint32_t>();
    bool useValidDescriptor = fdp.ConsumeBool();
    bool writeEvent = fdp.ConsumeBool();
    bool writeSeqnum = fdp.ConsumeBool();
    int32_t clientSize = fdp.ConsumeIntegral<int32_t>();
    int64_t seqnum = fdp.ConsumeIntegral<int64_t>();
    std::string content = fdp.ConsumeRandomLengthString(256);

    // fuzz AuthEventCallbackStub
    {
        FuzzEventCallbackStub stub;
        MessageParcel parcel;
        if (useValidDescriptor) {
            parcel.WriteInterfaceToken(AuthEventCallbackStub::GetDescriptor());
        } else {
            parcel.WriteInterfaceToken(u"fuzz.invalid.descriptor");
        }
        if (writeEvent) {
            AuthEvent event(1001, content);
            event.Marshalling(parcel);
        }
        if (writeSeqnum) {
            parcel.WriteInt64(seqnum);
        }
        MessageParcel reply;
        MessageOption option;
        stub.OnRemoteRequest(code, parcel, reply, option);
    }

    // fuzz AuthProviderCallbackStub
    {
        FuzzProviderCallbackStub stub;
        MessageParcel parcel;
        if (useValidDescriptor) {
            parcel.WriteInterfaceToken(AuthProviderCallbackStub::GetDescriptor());
        } else {
            parcel.WriteInterfaceToken(u"fuzz.invalid.descriptor");
        }
        parcel.WriteInt32(clientSize);
        if (clientSize > 0 && clientSize < 16) {
            for (int32_t i = 0; i < clientSize; ++i) {
                AuthClientInfo info;
                info.SetClientId("fuzz_" + std::to_string(i));
                info.Marshalling(parcel);
            }
        }
        MessageParcel reply;
        MessageOption option;
        stub.OnRemoteRequest(code, parcel, reply, option);
    }

    // fuzz AuthResultCallbackStub
    {
        FuzzResultCallbackStub stub;
        MessageParcel parcel;
        if (useValidDescriptor) {
            parcel.WriteInterfaceToken(AuthResultCallbackStub::GetDescriptor());
        } else {
            parcel.WriteInterfaceToken(u"fuzz.invalid.descriptor");
        }
        if (writeEvent) {
            AuthResult result;
            result.SetMergedAuthStrategy(AuthStrategy::DENY);
            result.Marshalling(parcel);
        }
        MessageParcel reply;
        MessageOption option;
        stub.OnRemoteRequest(code, parcel, reply, option);
    }

    return true;
}
#else
bool AuthCallbackStubFuzzTest(const uint8_t *data, size_t size)
{
    return true;
}
#endif

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    AuthCallbackStubFuzzTest(data, size);
    return 0;
}

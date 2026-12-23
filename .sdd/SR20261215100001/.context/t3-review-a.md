# Reviewer A 报告（T3）

- verdict: pass
- covered_dimensions: [requirements, security, evolution]

## findings

| 字段 | 内容 |
|---|---|
| id | A-1 |
| severity | low |
| dimension | requirements |
| subcategory | 端到端用例稳健性（单例 mock + 后台周期调用者的期望泄漏） |
| file | test/unittest/data_collect/sa/data_statistics_test.cpp |
| line | 110-111 |
| evidence | E2E 用例在进程级单例 mock 上设置精确一次基数的期望：`EXPECT_CALL(SecurityCollector::DataCollection::GetInstance(), QueryCollectorsStats).WillOnce(Return(increments))`。mock 的 `GetInstance()` 是头文件内 static local（test/unittest/mock/data_collection/data_collection.h:50-54），进程存活期间唯一实例；T3 接线后，DataStatistics 单例的 RunLoop 线程（services/data_collect/store/src/data_statistics.cpp:170-186）在测试进程内每 300s 经 provider 调用一次该 mock 方法，且该线程存活至进程退出（退出时 RunLoop 先因 `!running_` break，不再拉取，见 data_statistics.cpp:177-179）。若测试进程在 E2E 用例结束 300s 后仍在运行（慢速设备/CI 上多套件串行），RunLoop 的后续调用会命中已饱和的 WillOnce（基数恰为 1），gmock 在后台线程报告 over-saturated/unexpected call，产生与任何用例无关的伪失败，难以归因。既有用例对单例 mock 的 EXPECT_CALL 均无后台周期性调用者，此风险为 T3 接线新引入。 |
| impact | 极低概率的测试伪失败/日志噪音；不影响生产代码，不影响单测断言本身的正确性。 |
| recommendation | 在用例断言完成后清理期望，避免其泄漏到后续进程生命周期：`testing::Mock::VerifyAndClearExpectations(&SecurityCollector::DataCollection::GetInstance());`；或改用 `ON_CALL(...).WillByDefault(Return(increments))` + `EXPECT_CALL(...).Times(AtLeast(1))`。 |
| status | open |

## 审查摘要

T3 变更与 dev-design 3.4 及验收 1/5/6/7 逐项核对一致：ADSM 构造函数在 dlopen eventFilter_/eventWrapper_ 之后（acquire_data_subscribe_manager.cpp:112-116）以无捕获 lambda 注册 provider，转调 `DataCollection::GetInstance().QueryCollectorsStats()`，`UploadEvent` 入口的 `IncrementRecv`（:785）未动（diff 仅构造函数内 5 行新增）。安全维度核实：DataStatistics 经 magic-static 惰性构造（data_statistics.cpp:31-35），RunLoop 线程与 `SetCollectorStatsProvider` 均在 `mutex_` 下读写 provider，无竞态；跨 .so 调用沿既有 SubscribeCollectors 同机制（`DataCollection::GetInstance` 为 data_collection.cpp:32 的带外定义，经 security_collector_manager.map `DataCollection::*` 通配导出，全仓共享单实例）；T2 已登记的退出期单例析构顺序风险经核 RunLoop 关停路径先 break 后不拉取，T3 未触发新路径。演进维度核实：mock data_collection 新增 `MOCK_METHOD0(QueryCollectorsStats, ...)`（含 `<cstdint>/<unordered_map>` include）为纯增量，3 个使用该 mock 的单测目标（SecurityGuardDataCollectSaTest、SecurityCollectorTest、SecurityCollectorRunManagerTest）均链接 gmock 且不受影响；10 个编译 ADSM 的 fuzz 目标各自编译真实 data_collection.cpp 或链接 security_collector_manager，配合 T2 的 no-op fuzz mock，符号均能解析，无编译/链接破坏；4 份 data_statistics.h（生产 + 3 stub）md5 一致。E2E 用例 `ShouldRegisterProviderWhileAdsmConstructed`（data_statistics_test.cpp:104-118）通过 EXPECT_CALL 证明单例 provider 恰为 ADSM 注册的转调 lambda，真实覆盖"注册后 provider 生效"。仅 1 条 low 级测试稳健性 finding（A-1），不阻断。另注：tasks-overview 中 T3 执行记录尚未填写（编译/单测回归证据待 task-dev 收口时补记），本环境无 OHOS 源码根构建环境，编译结论基于静态符号/头文件/构建文件证据链。

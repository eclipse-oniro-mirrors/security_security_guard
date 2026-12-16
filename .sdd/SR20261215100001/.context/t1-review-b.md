# Reviewer B 报告（T1）

- verdict: pass
- covered_dimensions: [performance, structure, readability, evolution]
- reviewed_digest: sha256:0e7b80b0bd4aa6e531271580becfffc1f8934e59c09d130a7b9e7721457143c8（`git diff HEAD` 实测匹配工作单 digest）

## findings

### B-1

- id: B-1
- severity: low
- dimension: evolution
- subcategory: 跨仓隐式契约（接口契约未固化）
- file: services/collector_manager/src/data_collection.cpp
- line: 540-544（配套证据 services/collector_manager/src/lib_loader.cpp:62-76、services/collector_manager/src/data_collection.cpp:551-565、interfaces/inner_api/collector/include/i_collector.h:37-39）
- evidence: `QueryCollectorsStats` 对 `eventIdToLoaderMap_` 每个条目调 `it.second.CallGetCollector()`；`LibLoader::CallGetCollector`（lib_loader.cpp:62-76）每次执行 `dlsym(m_handle, "GetCollector")` 后调用 ext 工厂 `GetCollector()` 并原样返回其产物。`MergeCollectorsStats`（data_collection.cpp:551-565）以裸 `ICollector*` 指针身份用 `std::set<ICollector*>` 去重。
- impact: 实例去重乃至整个拉模式统计的正确性，都依赖"ext 侧 `GetCollector()` 工厂对同一 .so 返回稳定（单例）实例"这一前提：若 ext 每次返回新实例，指针去重永不命中，且每个新实例计数恒为零——统计将静默归零（无崩溃、无报错、无日志），只能在 T3 上机集成验证（tasks-overview 待处理用例登记的唯一真机项）时暴露。该约束目前只记录在 dev-design.md §3.2（base 侧工程约束），而 OEM 采集器作者实际面对的契约面 `i_collector.h` 仅从调用方视角写了 "FetchAndReset 语义要求同一实例每窗口至多调用一次"（i_collector.h:38），未要求 `GetCollector()` 返回稳定实例。
- recommendation: 在 `i_collector.h` 的 `CollectStats` 注释中补一行 ext 侧前置契约（如"要求 GetCollector 对同一 .so 返回稳定实例，实例不稳定时统计恒为空"），或在 dev-design §3.1 中显式记为对 ext 仓的接口要求；使 T3 对接 kernel_monitor 时该前提可见、可检。
- status: open

### B-2

- id: B-2
- severity: low
- dimension: readability
- subcategory: 测试用例命名未表达测试意图
- file: test/unittest/security_collector/data_collection/src/data_collection_test.cpp
- line: 682-739（6 个新用例名：CollectStats01 / QueryCollectorsStats01 / QueryCollectorsStats02 / MergeCollectorsStats01-03）
- evidence: `.sdd/spec.md` 测试用例规范明确要求"用例名体现出该用例的测试意图，避免只是简单的被测方法名+编号"，并把方法名+编号列为反例（spec.md:306-314）。新增 6 例命名恰为"被测方法名+编号"：`QueryCollectorsStats02` 的名字完全看不出它覆盖的是"LibLoader 未 LoadLib 时跳过空采集器"场景。每个用例体内有意图注释（:684/:692/:699/:708/:723/:734），但 gtest 失败输出只打印用例名，场景意图在失败报告里不可见。
- impact: 低。失败时需翻回源文件比对注释才能定位场景；对 6 例的回归定位成本略有增加。需如实说明：该文件既有 40+ 用例均为方法名+编号风格，新用例与文件局部惯例一致，属于 spec 要求与文件现状的冲突，故仅定 low。
- recommendation: 新增用例改为场景化命名，如 `CollectStats_DefaultImplReturnsEmpty`、`QueryCollectorsStats_EmptyWithoutLoaders`、`QueryCollectorsStats_SkipsUnloadedCollector`、`MergeCollectorsStats_MergesByEventId`、`MergeCollectorsStats_DedupsByInstance`、`MergeCollectorsStats_HandlesNullAndDefault`；仅改新用例，不要求回改既有用例。
- status: open

## 审查摘要

审查范围为 T1 变更的 5 个文件（git diff HEAD，digest 实测匹配工作单），并对照 dev-design §3.1/§3.2/§6 与 tasks-overview T1 边界逐项核验：接口末尾追加默认虚函数、opMutex_ 下遍历 + 按实例去重 + 按 eventId 聚合、6 例单测、stub 影子头同步均与设计一致，无越界改动（map 文件经 `DataCollection::*` 通配已覆盖导出，实测确认 services/collector_manager/security_collector_manager.map:19）。性能维度专门评估了任务书点名的三个点：① opMutex_ 持锁范围为纯内存遍历 + M 次 dlsym + K 次 ext 虚调用，µs–ms 量级且每 5 分钟一次，与 QuerySecurityEvent 既有"锁内执行采集器代码"先例一致，无锁序问题（全程仅取一把锁，符合 data_collection.h:73-75 约定）；② CallGetCollector 每 eventId 一次 dlsym 的既有行为被周期化放大，总负载为 M×µs/5min，可忽略；③ `MergeCollectorsStats(collectors)` 以左值传值产生一次指针向量拷贝，影响可忽略。结构维度确认拆分与 static 放置由可测性驱动且与任务描述一致，data_collect 对 collector_manager 的既有依赖（services/data_collect/BUILD.gn:124）与 ADSM 既有 include（acquire_data_subscribe_manager.cpp:35）保证 T2/T3 接线无结构障碍，返回类型与 §3.3 provider 签名精确对齐。综上无 critical/high/medium 问题，2 条 low（ext 实例稳定性契约未固化到接口面、新用例命名未表达意图）不阻塞合入，verdict 为 pass。

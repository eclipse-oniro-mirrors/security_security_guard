# 采集器收包统计贯通任务计划

## 元信息

- SR 编号：SR20261215100001
- AR 编号：无（dev 入口）
- 来源设计文档（唯一事实来源）：`.sdd/SR20261215100001/dev-design.md`（第 3 节「base 仓改动」为实现设计事实来源，第 6 节「验收标准」为验证规格事实来源）
- 来源测试规格：`.sdd/SR20261215100001/dev-design.md` 第 6 节「验收标准」（轻量模式，无独立测试设计文档）
- 来源门禁结果：未执行（用户直接进入任务拆分，dev-design-gate 可选未跑）
- 任务总数：3
- 生成时间：2026-12-16

## 执行规则

- `dev-design.md` 是实现设计与验证规格的唯一事实来源。开发每个任务前必须完整读取该文档，尤其是第 3 节「base 仓改动」与第 6 节「验收标准」。
- 按串行执行顺序逐个执行，编号与顺序一致；同一时刻只开发一个任务。
- 设计文档发生变化时，停止开发，重新生成、确认任务计划。
- 设计中标注"维持现状不动"的既有计数点/字段（IncrementRecv、tokenDrop/queueDrop/publish 计数点、300s 周期）不得顺手改动。

## 串行执行顺序

```text
T1 → T2 → T3
```

## 任务计划

| 编号 | 任务 | 做什么 | 改哪些文件 | 验证哪些用例 | 前置 |
|---|---|---|---|---|---|
| T1 | ICollector 统计虚函数与汇聚查询入口 | 在 ICollector 接口末尾追加 `CollectStats()` 默认虚函数（返回空 map，未接入采集器零成本兼容）；DataCollection 新增 `QueryCollectorsStats()`：opMutex_ 下遍历 eventIdToLoaderMap_，按 ICollector 实例去重（同 .so 挂多 eventId 时每实例只调一次，避免 FetchAndReset 增量被吞）后逐个调用 `CollectStats()`，按 eventId 聚合返回；补单测（默认实现返回空 map、聚合正确、实例去重、无采集器返回空 map） | `interfaces/inner_api/collector/include/i_collector.h`（修改）；`services/collector_manager/include/data_collection.h`、`src/data_collection.cpp`（修改）；`test/unittest/security_collector/data_collection/src/data_collection_test.cpp`（扩展） | 验收 2、3 及本任务编译 | 无 |
| T2 | DataStatistics collectRecv 窗口合并打印与 provider 注入 | DataStatistics 新增 `SetCollectorStatsProvider(std::function<std::unordered_map<int64_t, uint64_t>()>)`；RunLoop 每窗口（300s 保持）打印前经 provider 拉取一次增量（拉取时不持 statsMutex_），按 eventId 合入 per-eventId 打印行（新增 collectRecv 字段，与 recv/tokenDrop/queueDrop/publish 同行）；仅采集器侧有增量的 eventId 也打印（recv=0）；全零跳过条件扩为五字段；provider 未注册时行为与现状完全一致；同步 3 处测试 stub 影子头并补单测（provider 注入生效/未注册行为不变/合并行格式/union 打印/窗口清零保持） | `services/data_collect/store/include/data_statistics.h`、`src/data_statistics.cpp`（修改）；`test/unittest/data_collect/sa/data_statistics.h`、`test/unittest/data_collect/database_manager/data_statistics.h`、`test/unittest/data_collect/include/data_statistics.h`（stub 同步）；新增单测（落位由实现阶段按现有 target 决定，如 data_collect 测试 target） | 验收 4 及本任务编译 | 无 |
| T3 | ADSM 注册 provider 端到端接线 | ADSM 构造函数初始化处（dlopen eventFilter_/eventWrapper_ 之后）注册 `SetCollectorStatsProvider`（lambda 转调 `DataCollection::GetInstance().QueryCollectorsStats()`），打通"采集器 CollectStats → DataCollection 聚合 → DataStatistics 窗口合并打印"链路；补端到端单测（注册后 provider 生效，stub 采集器上报增量可在统计侧拉取到）；完成全量编译与既有单测回归 | `services/data_collect/sa/acquire_data_subscribe_manager.cpp`（修改）；端到端单测（data_collect sa 侧测试文件与 BUILD.gn 按现有模式落位） | 验收 1、5、6、7 | T1、T2 |

计划表不保存阶段进度。`task-dev` 只在「执行记录」中写最终 `Completed` 或 `Blocked` 交接。

## 存疑汇总

任务计划确认前本节必须为空。若存在问题，使用下表记录并返回对应上游阶段处理。

| 编号 | 存疑项 | 涉及任务 | 需要确认的问题 | 回流阶段 |
|---|---|---|---|---|

（无）

## 待处理用例登记

仅登记不影响当前任务主要完成状态的补充性验证；核心验证不得待处理。

| 用例编号 | 所在任务 | 依赖任务 | 当前无法执行原因 | 最终责任任务 | 状态 |
|---|---|---|---|---|---|
| 上机集成验证：真机 ext 采集器（kernel_monitor）CollectStats override 返回真实增量，设备日志出现含 collectRecv 的合并打印行，collectRecv - recv 差值可归因采集器内部丢弃 | T3 | T3 | 本机无真机 ext 仓联动环境；单测以 stub 采集器覆盖拉取链路，ext 仓改动不在本仓范围 | T3（本 SR 收尾） | Pending |
| DataCollectionTest 设备运行：T1 新增 6 例（默认空 map、无采集器空返回、未加载 lib 跳过、按 eventId 聚合、同实例去重仅调一次、空/空指针/默认实现） | T1 | T1 | 本机为 x86_64，测试产物为 ARM 32-bit 交叉编译不可执行；已验证编译全绿与 6 例注册进测试产物 | T3（本 SR 收尾统一上机回归） | Pending |
| SecurityGuardDataCollectSaTest 设备运行：T2 新增 5 例（合并单行+精确格式、仅采集器增量打印不落表、五零跳过、未注册拉空、注册后拉取调用） | T2 | T2 | 同上（ARM 交叉编译不可本机执行）；已验证编译全绿与 5 例注册进测试产物 | T3（本 SR 收尾统一上机回归） | Pending |

## 执行记录

由 `task-dev` 在每个任务完成或阻塞时追加一条记录；`task-split` 不预填。

### T1：ICollector 统计虚函数与汇聚查询入口

- 状态：Completed
- 修改文件：修改 `interfaces/inner_api/collector/include/i_collector.h`（+CollectStats 默认虚函数与稳定实例契约注释）、`services/collector_manager/include/data_collection.h`、`src/data_collection.cpp`（+QueryCollectorsStats/MergeCollectorsStats）、`test/unittest/security_collector/data_collection/include/data_collection.h`（stub 影子头同步）、`test/unittest/security_collector/data_collection/src/data_collection_test.cpp`（+StatsCollector stub 与 6 例意图命名用例）
- 核心实现：ICollector 末尾追加内联默认 `CollectStats()` 返回空 map（未接入采集器零成本兼容，头内联无符号导出问题）；`QueryCollectorsStats()` 在 opMutex_ 下遍历 eventIdToLoaderMap_（防与 CloseLib 的 dlclose 竞态）、跳过未加载项，经私有静态 `MergeCollectorsStats` 按 ICollector 指针去重后逐实例调用一次 CollectStats 并按 eventId 聚合（FetchAndReset 语义防同 .so 挂多 eventId 时增量被吞）；聚合逻辑抽为可测静态函数以绕开 LibLoader 真实 dlopen 注入障碍
- 设计偏差：无
- 待处理：DataCollectionTest 6 例设备运行（见待处理用例登记，T3 收尾统一上机回归）
- 后续须知：T2/T3 须知——① 拉取返回类型为 `std::unordered_map<int64_t, uint64_t>`（eventId→增量）；② T3 的 ADSM provider lambda 跨 .so 转调 `DataCollection::GetInstance().QueryCollectorsStats()`，符号经 `security_collector_manager.map` 的 `DataCollection::*` 通配导出已验证；③ ext 侧接入时须保证 GetCollector 工厂返回稳定实例（契约已固化在 i_collector.h 注释）
- 证据：单独执行模式（无 AAW step）；`hb build security_guard -t` 编译全绿（131 目标）；`llvm-nm` 验证 libsecurity_collector_manager.z.so 导出 QueryCollectorsStats/MergeCollectorsStats 两符号；语义 Review 双 Reviewer pass，2 条 low（B-1 接口契约注释、B-2 测试意图命名）全部修复（报告 `.context/t1-review-report.md`、重验 `.context/t1-revalidation.md`）；CodeCheck mock 模式 pass（`.context/t1-codecheck-report.json`）
- 候选提交信息：`feat(sg): add ICollector CollectStats default virtual and DataCollection QueryCollectorsStats aggregation (T1)`

### T2：DataStatistics collectRecv 窗口合并打印与 provider 注入

- 状态：Completed
- 修改文件：修改 `services/data_collect/store/include/data_statistics.h`、`src/data_statistics.cpp`（provider 注入 + RunLoop 拉取合并打印）；同步 3 处单测 stub（`test/unittest/data_collect/{sa,database_manager,include}/data_statistics.h`，与生产头 md5 一致）与 fuzz mock（`test/fuzztest/mock/data_statistics/{data_statistics.h,data_statistics.cpp}` 补 no-op SetCollectorStatsProvider）；新增 `test/unittest/data_collect/sa/data_statistics_test.cpp`（5 例）并登记 `test/unittest/data_collect/BUILD.gn`
- 核心实现：`SetCollectorStatsProvider(std::function<unordered_map<int64_t,uint64_t>()>)` 在 mutex_ 下赋值；RunLoop 每窗口（300s 保持）打印前经 `PullCollectorStats` 拉取一次增量（调用方持 mutex_ 约定、不持 statsMutex_，锁序 mutex_→opMutex_ 无环）；`ReportWindow` 按 eventId 升序并集合并为单行打印（新增 collectRecv 字段，仅采集器侧有增量的 eventId 也打印且不落框架计数表，五字段全零跳过，打印后框架计数清零），锁内仅快照+清零、锁外格式化/打印（statsMutex_ 为热路径共用锁），返回打印行供单测断言
- 设计偏差：无（验收 4"provider 未注册打印行为与现状一致"经 Review 澄清为节奏/清零/跳过语义一致，collectRecv 字段常驻未注册恒 0，已回写 dev-design 3.3 口径注记）
- 待处理：单测 5 例设备运行（见待处理用例登记，T3 收尾统一上机回归）
- 后续须知：T3 须知——① ADSM 构造函数注册 `DataStatistics::GetInstance().SetCollectorStatsProvider(...)`，lambda 转调 `DataCollection::GetInstance().QueryCollectorsStats()`（fuzz mock 已备 no-op，ADSM 编译不受 fuzz 目标影响）；② provider 只需注册一次，无需反注册（退出期跨单例析构顺序为登记的理论风险，见 t2-review-report A-3）；③ 单测 stub 3 份与 fuzz mock 均已含新接口，后续改 data_statistics.h 必须同步 4 处（3 stub + 1 fuzz mock）
- 证据：单独执行模式（无 AAW step）；`hb build security_guard -t` 编译全绿（含 fuzz 目标）；SecurityGuardDataCollectSaTest 产物 5 个新增用例注册确认；语义 Review 双 Reviewer pass，6 findings（3 修复/A-1 A-2 B-1、1 登记/A-3、1 拒绝/B-2、1 无需处置/B-3，报告 `.context/t2-review-report.md`、重验 `.context/t2-revalidation.md`）；CodeCheck mock 模式 pass（`.context/t2-codecheck-report.json`）
- 交付后追加调整（2026-12-17）：① 按用户要求 ReportWindow（55 行超限）拆为 SnapshotWindow（36 行，锁内快照/并集/清零/五零跳过）+ ReportWindow（15 行，锁外格式化/打印），WindowStats 提为类内私有嵌套结构，3 处 stub 同步；② 对齐用户手工调整后的打印字段顺序（eventId, collectRecv, recv, tokenDrop, queueDrop, publish），同步修正 2 处测试断言（原断言为旧顺序，真机必失败）；重验 `hb build security_guard -t` 全绿
- 候选提交信息：`feat(sg): add collector stats provider and merge collectRecv into DataStatistics window report (T2)`

### T3：ADSM 注册 provider 端到端接线

- 状态：Completed
- 修改文件：修改 `services/data_collect/sa/acquire_data_subscribe_manager.cpp`（构造函数尾部注册 provider）、`test/unittest/mock/data_collection/data_collection.h`（mock 补 QueryCollectorsStats）、`test/unittest/data_collect/sa/data_statistics_test.cpp`（新增端到端用例）
- 核心实现：ADSM 构造函数 dlopen 初始化后调用 `DataStatistics::GetInstance().SetCollectorStatsProvider(...)`，lambda 无捕获、拉取时才转调 `SecurityCollector::DataCollection::GetInstance().QueryCollectorsStats()`（避免初始化顺序依赖，跨 .so 沿既有 SubscribeCollectors 符号机制）；sgRecv 计数点（UploadEvent 入口 IncrementRecv）未动；端到端用例构造 ADSM 后经 EXPECT_CALL 注入 mock 增量、持 mutex_ 调 PullCollectorStats 断言拉取结果，末尾 VerifyAndClearExpectations 防单例 mock 期望泄漏
- 设计偏差：无
- 待处理：DataCollectionTest 6 例、SaTest data_statistics 6 例（含本任务端到端 1 例）设备运行与真机 ext 采集器联动验证（见待处理用例登记，Pending，需上机环境）
- 后续须知：① 采集器收包统计贯通链路（ICollector::CollectStats → DataCollection 聚合去重 → provider 拉取 → 窗口合并打印）已闭环，ext 仓侧接入时须保证 GetCollector 工厂返回稳定实例（契约见 i_collector.h 注释）；② 统计线程随 SA 启动常驻（B-1 接受的设计代价）；③ provider 为覆盖式单槽，当前唯一注册方 ADSM，出现第二注册方需改 append 语义；④ 后续修改 data_statistics.h 需同步 3 处单测 stub + 1 处 fuzz mock；修改 data_collection.h 需同步 1 处单测 mock（test/unittest/mock/data_collection）+ 1 处 DataCollectionTest stub（test/unittest/security_collector/data_collection/include）
- 证据：单独执行模式（无 AAW step）；`hb build security_guard -t` 编译全绿；llvm-nm 验证 libsg_collect_service.z.so 含 DataCollection::QueryCollectorsStats 未定义引用（跨 .so 接线成立）、security_collector_manager.z.so 导出该符号；SaTest 产物端到端用例注册确认；语义 Review 双 Reviewer pass，3 findings（1 修复/A-1 VerifyAndClearExpectations、1 接受/B-1 统计线程常驻、1 记录/B-2 单槽语义，报告 `.context/t3-review-report.md`、重验 `.context/t3-revalidation.md`）；CodeCheck mock 模式 pass（`.context/t3-codecheck-report.json`）
- 候选提交信息：`feat(sg): register collector stats provider in ADSM to bridge collectRecv end-to-end (T3)`

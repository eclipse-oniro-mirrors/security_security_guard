# 采集器收包统计贯通（拉模式）· dev 设计

> 状态：正式稿 v1
> 基线：master `f168e61`（!555 feat-observability-event-stats 合入后）。用户设计文档原文 + 2026-12-16 代码核实修订。
> 修订说明：① 设计文档中"框架侧 sgRecv/tokenDrop/queueDrop/publish"对应已合入代码的 per-eventId 五字段窗口统计（recv/tokenDrop/queueDrop/publish），字段名与计数点以现状为准，本次不改动；② 设计文档"3 分钟窗口"实为 300s（5min）打印周期，维持现状；③ "IncrementSgRecv/sgRecv" 即现有 `IncrementRecv/recv`，计数点已存在于 `UploadEvent` 入口（含外部 RequestDataSubmit 来源），本次不改动。

## 1. 背景与目标

文件事件（0x1C000007 等）从内核采集到订阅方分发经过多级管道（内核 ringbuf → 采集器解析/过滤/限流 → 框架分发 → 订阅方），偶发"某条事件丢了难定位"。此前仅有框架侧（security_guard 仓）分发环节的收包计数，采集器内部（过滤/限流）丢弃完全不可见，sgRecv 与实际收包之间的差值无法归因。

目标：将 base 仓 DataStatistics 事件量统计与 ext 仓采集器层统计打通，采用方案 B（拉模式）——采集器只对"收到的事件"按 eventId 原子记账，框架侧统计线程周期性经虚函数拉取增量，与框架侧 sgRecv/tokenDrop/queueDrop/publish 在同一窗口合并打印。通过 collectRecv - sgRecv 差值推断采集器内部丢弃量。

选择拉模式的理由：

- dlopen 插件与宿主统计打通时，采集器本地记账 + 宿主打印前拉增量，统计窗口天然对齐，无需两边各起打印线程对时钟；
- 追加虚函数（CollectStats）只保证源码兼容，不保证 vtable 二进制兼容，需整镜像同版本编译（本项目满足）。

## 2. 总体架构

```text
                     security_guard（框架，.so 宿主）                      security_guard_ext（采集器 .so）
 ┌─────────────────────────────────────────────────────┐      ┌──────────────────────────────────────────────┐
 │ DataCollect SA / ADSM                                │      │ kernel_monitor（首个接入，其它采集器可复用）   │
 │   收到订阅事件 → IncrementSgRecv（sgRecv 计数）        │      │                                              │
 │                                                     │ 拉取  │  DataStatistics（ext 公共头，每 .so 独立实例）│
 │ DataStatistics（store 层）                            │─────▶│   Increment(eventId)  原子累计收包            │
 │   SetCollectorStatsProvider(拉取聚合入口)             │ 每窗口│   FetchAndReset()      取走增量并清零          │
 │   RunLoop 周期打印：                                  │      │                                              │
 │     sgRecv/collectRecv/tokenDrop/                    │      │  ICollector::CollectStats() override          │
 │     queueDrop/publish 单行合并                        │      │   = FetchAndReset()                           │
 └─────────────────────────────────────────────────────┘      └──────────────────────────────────────────────┘
```

推断关系：collectRecv - sgRecv ≈ 采集器内部丢弃数（默认过滤不计，实际只剩令牌桶限流丢弃）。

## 3. base 仓改动（本次实现范围）

### 3.1 ICollector 接口（interfaces/inner_api/collector/include/i_collector.h）

接口末尾追加默认虚函数（源码兼容；vtable 二进制兼容性不保证，整镜像同版本编译安全）：

```cpp
virtual std::unordered_map<int64_t, uint64_t> CollectStats() { return {}; }
```

默认返回空 map，未接入统计的采集器零成本兼容。头文件内联默认实现，无符号导出问题。

### 3.2 汇聚入口（services/collector_manager）

`DataCollection` 新增 `QueryCollectorsStats()`：在 `opMutex_` 保护下遍历 `eventIdToLoaderMap_` 加载的各 `ICollector`，逐一调用 `CollectStats()`，按 eventId 聚合返回（返回类型 `std::unordered_map<int64_t, uint64_t>`）。

工程约束（代码核实结论）：

- **按 ICollector 实例去重**：`eventIdToLoaderMap_` 按 eventId 注册 LibLoader，同一采集器 .so（同一 ICollector 实例）可能挂在多个 eventId 下；ext 侧 `CollectStats()` 为 FetchAndReset 语义（取走增量并清零），同一实例被调用多次会吞掉/漏掉增量，必须按实例去重、每实例只调用一次。
- **锁约定**：在 `opMutex_` 下遍历并调用 `CollectStats()`，对齐 data_collection.h 既有约定"串行化……与采集器代码执行"。
- **符号导出**：`security_collector_manager.map` 已以 `DataCollection::*` 通配导出，无需改 map。

### 3.3 DataStatistics（store 层，services/data_collect/store）

新增 provider 注入：`SetCollectorStatsProvider(std::function<std::unordered_map<int64_t, uint64_t>()>)`，由 ADSM 在初始化时注册（内部转调 `QueryCollectorsStats`）。

`RunLoop` 统计线程每窗口（300s，维持现状）打印前先经 provider 拉取一次采集器增量，与框架侧 recv/tokenDrop/queueDrop/publish 同窗口合并为同一行 per-eventId 打印（新增 collectRecv 字段）：

- 拉取结果按 eventId 合入本窗口打印行；仅采集器侧有增量、框架侧 `eventStatsMap_` 无条目的 eventId 也打印该行（recv=0，正是"采集器收到了框架没收到"的关键诊断场景）；
- 全零跳过条件扩为五字段全零（含 collectRecv）；
- 现有四个 `Increment*` 接口、`EventStats` 结构、计数点、打印后 reset 的窗口语义均不动；
- provider 未注册（nullptr）时，打印行为与现状完全一致（口径注记：指窗口节奏、清零、跳过语义与现状一致；打印行常驻 collectRecv 字段、未注册时恒为 0，不切换回旧 4 字段格式，避免同一日志出现两种格式）；
- 锁序约束：调用 provider 时不持有 `statsMutex_`（provider 内部会取 DataCollection 的 `opMutex_`，先拉取到局部 map 再合入打印）。

### 3.4 ADSM（services/data_collect/sa/acquire_data_subscribe_manager.cpp）

构造函数初始化处（dlopen eventFilter_/eventWrapper_ 之后）注册 `SetCollectorStatsProvider`，lambda 转调 `DataCollection::GetInstance().QueryCollectorsStats()`。

sgRecv 计数点已存在：`UploadEvent` 入口的 `IncrementRecv`（现 :780），不动。

## 4. 现状基线（代码核实，基线 f168e61）

- 框架侧 per-eventId 五字段窗口统计已合入：`struct EventStats { recvCount, tokenDropCount, queueDropCount, publishCount }`（atomic），`IncrementRecv/IncrementTokenDrop/IncrementQueueDrop/IncrementPublish(int64_t eventId)`，`RunLoop` 300s 打印增量后 reset，仅打印非全零 eventId。
- 计数点：`IncrementRecv` = ADSM `UploadEvent` 入口（含外部 RequestDataSubmit 提交来源）；`IncrementTokenDrop` = `RequestDataSubmit` 令牌桶丢弃（data_collect_manager_service.cpp:232）；`IncrementQueueDrop` = `BatchUploadEvent`/`UploadEventImmediately` 任务队列溢出（g_taskCount 超限，ADSM :817/:835）；`IncrementPublish` = `PublishEventToSub` 路径（ADSM :936）。
- ext 仓改动（DataStatistics 公共头 Increment/FetchAndReset、kernel_monitor 的 CollectStats override）不在本仓范围；未接入采集器经默认实现返回空 map，零成本兼容。
- 测试基线：`test/unittest/security_collector/data_collection/src/data_collection_test.cpp`（`#define private public` + TestCollector stub 模式）可扩展覆盖 QueryCollectorsStats；`test/unittest/data_collect/{sa,database_manager,include}/data_statistics.h` 为 3 处测试 stub 影子头，接口变更需同步。

## 5. 影响文件清单

| 落点 | 文件 | 改动 |
|---|---|---|
| ICollector 接口 | `interfaces/inner_api/collector/include/i_collector.h` | 末尾追加 `CollectStats()` 默认虚函数 |
| 汇聚入口 | `services/collector_manager/include/data_collection.h`、`src/data_collection.cpp` | 新增 `QueryCollectorsStats()`（含实例去重） |
| 统计合并 | `services/data_collect/store/include/data_statistics.h`、`src/data_statistics.cpp` | 新增 provider 注入与 RunLoop 拉取合并打印 |
| ADSM 接线 | `services/data_collect/sa/acquire_data_subscribe_manager.cpp` | 构造函数注册 provider |
| 测试 | `test/unittest/security_collector/data_collection/src/data_collection_test.cpp`、`test/unittest/data_collect/**`（3 处 data_statistics.h stub 同步 + 新增单测） | 单测扩展 |

## 6. 验收标准

1. **编译**：security_guard 全量构建通过（含 sanitize/version_script 约束；QueryCollectorsStats 经 `DataCollection::*` 通配导出，无需改 map）。
2. **接口兼容**：`ICollector::CollectStats()` 默认实现返回空 map；未 override 的既有采集器路径行为无变化。
3. **汇聚正确性**：`QueryCollectorsStats()` 按 eventId 聚合各采集器 `CollectStats()` 结果；同一 ICollector 实例（同 .so 挂多 eventId）只调用一次 `CollectStats()`；无加载采集器时返回空 map。
4. **统计合并**：provider 未注册时窗口打印与现状完全一致；注册后每窗口打印前拉取一次增量，per-eventId 打印行含 collectRecv 字段（与 recv/tokenDrop/queueDrop/publish 同行）；仅采集器侧有增量的 eventId 也打印（recv=0）；打印后窗口清零语义保持。
5. **接线**：ADSM 构造函数注册 provider（转调 `QueryCollectorsStats`）；`IncrementRecv` 计数点维持现状不动。
6. **单测**：覆盖 2-5 的新增单测通过；既有单测回归通过。
7. **日志格式**：per-eventId 单行合并打印，collectRecv 字段可辨识，可支撑 collectRecv - recv 差值归因。

## 7. 存疑

无。口径已全部澄清：sgRecv 含外部提交（维持现状计数点）；窗口周期 300s 保持；tokenDrop/queueDrop/publish 沿用已合入实现不改动；ext 仓改动不在本仓范围。

## 8. 可测试性建议（非规范性）

RunLoop 打印逻辑可抽取为独立函数（如 `ReportWindow()`，入参为 provider 拉取结果）由周期循环调用，便于单测直接调用并断言合并打印行为，避免依赖 300s 周期与线程时序；是否抽取由实现阶段决定，不构成验收约束。

# Reviewer B 报告（T3）

- verdict: pass
- covered_dimensions: [performance, structure, readability, evolution]

## findings

### B-1

- id: B-1
- severity: low
- dimension: performance
- subcategory: 常驻线程启动时机提前（SA 启动即起统计线程）
- file: services/data_collect/sa/acquire_data_subscribe_manager.cpp
- line: 114（结合 services/data_collect/store/src/data_statistics.cpp:152-156、170-185）
- evidence: T3 在 ADSM 构造函数尾部调用 `DataStatistics::GetInstance().SetCollectorStatsProvider(...)`，是本进程对 `DataStatistics` 单例的首次触碰点。该单例构造函数无条件启动 `loopThread_`（data_statistics.cpp:155，RunLoop 300s 周期）。基线（T2 合入后、T3 前）下，该单例仅由事件路径首次构造：`IncrementRecv`（acquire_data_subscribe_manager.cpp:785）、`IncrementQueueDrop`（:822/:840）、`IncrementPublish`（:941）及 `IncrementTokenDrop`（data_collect_manager_service.cpp:232）。
- impact: 零事件/事件稀少的设备上，SA 3524 启动即常驻一个统计线程（T3 前为"首个事件到达才启动"），每 300s 醒来一次执行空拉取链（provider → QueryCollectorsStats → opMutex_ → 空遍历）+ 五字段全零跳过，单次亚毫秒级。事件正常的设备无行为差异（线程迟早启动）。属 dev-design 3.4 指定注册位置（ADSM 构造）的必然伴生代价，量级可忽略。
- recommendation: 接受现状，无需改代码；若后续有线程数/常驻资源预算审计，登记该启动时机变化即可。可选知悉项：构造函数注释可补一句"首次触碰 DataStatistics 单例，统计线程随之启动"，便于后续线程归属排查。
- status: open

### B-2

- id: B-2
- severity: info
- dimension: evolution
- subcategory: provider 覆盖式单槽的扩展边界（评估记录，非缺陷）
- file: services/data_collect/store/src/data_statistics.cpp
- line: 84-85（结合 services/data_collect/store/include/data_statistics.h:52；当前全仓唯一注册点 acquire_data_subscribe_manager.cpp:114）
- evidence: `SetCollectorStatsProvider` 在 `mutex_` 下对 `collectorStatsProvider_` 直接覆盖赋值，无断言、无合并语义；经 grep 全仓确认调用点仅 ADSM 构造一处（Meyers 单例构造一次，天然唯一注册）。
- impact: 当前安全。扩展性边界：若未来出现第二统计源注册方（如网络层/配置层各自上报），覆盖式赋值将静默丢弃先注册者的统计且难以定位。另一方面，后续多采集器接入无需改动本接线——T1 的 `QueryCollectorsStats` 已按 ICollector 实例去重聚合，ext 侧新采集器仅 override `CollectStats` 即自动汇入本链路，T3 的 3 行 lambda 不构成演进瓶颈。
- recommendation: 无需现在改（单统计源为 dev-design 明确设计，避免臆造多 provider 抽象构成过度设计）；引入第二注册方时再改为 append 合并或断言唯一注册。记录该边界供后续参考。
- status: open

## 审查摘要

T3 变更克制且与 dev-design 3.4 / 验收 5 完全对齐：注册位置在 dlopen eventFilter_/eventWrapper_ 之后、构造函数收尾处，`SetCollectorStatsProvider` 在 `mutex_` 下一次性赋值，与刚启动即进入 300s 等待的 RunLoop 线程无竞争死锁窗口（即使抢先醒来也走 provider==nullptr 优雅降级）；lambda 无捕获（G.RES.05/06 合规）、拉取时才转调 `DataCollection`，跨 .so 间接调用每 300s 仅一次（符号经 `DataCollection::*` 通配导出，T1 已验证），无热路径影响；store 层不新增对 collector_manager 的直接依赖，由 sa 层 ADSM 接线打破方向约束，职责边界正确。可读性方面，两处注释均准确（"避免初始化顺序依赖"对应注册时不触碰 DataCollection 单例的事实；mock 默认返回空 map 对应 gmock 默认动作），`SecurityCollector::DataCollection` 全限定写法与本文件 10 余处既有先例一致，include 均复用既有头（:35/:39），测试用例名符合 spec "Should...While..." 句式。端到端用例质量良好：`(void)GetInstance()` 幂等保证注册先行（不依赖跨文件用例顺序），持 `mutex_` 调 `PullCollectorStats` 精确复现 RunLoop 调用契约，EXPECT_CALL 未消费即失败的机制反向保证"注册的 provider 确实转调 QueryCollectorsStats"，断言覆盖两个 eventId（含真实文件事件 0x1C000007）的增量透传；mock 签名与生产头一致（data_collection.h:48），stub 影子头与生产头 md5 一致（1d2f325f...），fuzz mock 的 no-op（T2 A-2 修复项）已落实，T3 编译依赖闭环。遗留 2 条非阻断 finding（1 low + 1 info）：统计线程启动时机提前（B-1，设计内代价、建议接受）与 provider 覆盖式单槽边界（B-2，当前唯一注册方、记录供后续）。

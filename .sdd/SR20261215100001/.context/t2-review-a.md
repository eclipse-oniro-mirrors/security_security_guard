# Reviewer A 报告（T2）

- verdict: pass
- covered_dimensions: [requirements, security, evolution]
- 审查范围：T2 六文件（services/data_collect/store/include/data_statistics.h、src/data_statistics.cpp、test/unittest/data_collect/{sa,database_manager,include}/data_statistics.h、test/unittest/data_collect/sa/data_statistics_test.cpp、test/unittest/data_collect/BUILD.gn）；T1 已评审通过的内容（i_collector.h、data_collection.*、data_collection_test.cpp）未重复报告。

## findings

### A-1
- id: A-1
- severity: low
- dimension: requirements
- subcategory: 验收条款字面偏差（未注册 provider 时的日志行格式）
- file: services/data_collect/store/src/data_statistics.cpp
- line: 132-133（对照基线 git HEAD 同文件 RunLoop 打印段）
- evidence: dev-design.md:67 与验收标准 4（dev-design.md:98）均要求"provider 未注册时窗口打印与现状完全一致"。基线实现（`git show HEAD:services/data_collect/store/src/data_statistics.cpp`）打印 `EventStats eventId=%{public}PRId64 recv=... tokenDrop=... queueDrop=... publish=...`，无 collectRecv 字段；新实现在 provider 未注册（`PullCollectorStats` 返回空 map）时仍统一打印 `EventStats eventId=X recv=N collectRecv=0 tokenDrop=... queueDrop=... publish=...`，行内容与现状不一致。语义行为（打印哪些 eventId、五字段全零跳过、打印后 exchange(0) 清零、300s 周期、eventId 升序）与现状完全一致；差异仅为未注册时行内多出常量 `collectRecv=0`。
- impact: 验收 4 前半句按字面不满足；但验收 7（dev-design.md:101）要求 collectRecv 字段可辨识的单行格式，若字段随注册状态增删会造成窗口间格式抖动，当前"字段常驻"的选择工程上更优。该行为 SGLOGI 维测日志非对外契约（非 HiSysEvent 打点、无版本化消费方），实际影响低。测试 `ShouldReturnEmptyWhilePullWithoutProvider` 仅断言未注册返回空 map，未（也无法按字面）断言"打印行与现状逐字节一致"。
- recommendation: 不改代码（保持字段常驻，格式稳定）；在 tasks-overview.md T2 执行记录"设计偏差"栏声明该口径，或将 dev-design 3.3 表述修订为"计数与窗口语义与现状完全一致，打印行统一携带 collectRecv 字段"。
- status: open

### A-2
- id: A-2
- severity: low
- dimension: evolution
- subcategory: 前向兼容（fuzz mock 影子头未同步，T3 接线后编译必失败）
- file: test/fuzztest/mock/data_statistics/data_statistics.h
- line: 28-31（类声明无 `SetCollectorStatsProvider`）
- evidence: `test/fuzztest/data_collect/datacollectmanagerservice_fuzzer/BUILD.gn:25` 与 `datacollectmanagerserviceclib_fuzzer/BUILD.gn:25` 均将 `test/fuzztest/mock/data_statistics` 置于首序 include_dirs，两目标分别编译 `acquire_data_subscribe_manager.cpp`（两文件 BUILD.gn:83）并链接 mock 版 `data_statistics.cpp`（:92/:95）。mock 类只声明 4 个 `Increment*`，无 `SetCollectorStatsProvider`。T3 计划在 ADSM 构造函数注册 provider（dev-design 3.4），届时这两个 fuzz 目标将直接编译失败（mock 头遮蔽真实头，ADSM 调用不存在的方法）。T2 当前状态无生产调用点，最新构建 143 步全绿（含全部 fuzz 目标 LINK），不受影响。
- impact: T3 执行"全量编译"时必现编译错误，除非 T3 同步 mock；属于任务拆分遗漏的第 4 处影子头（T2 计划只列了 3 处 unittest stub）。
- recommendation: 将"test/fuzztest/mock/data_statistics/data_statistics.h 与 data_statistics.cpp 补 `SetCollectorStatsProvider` 声明与空实现"写入 T3 改动清单/后续须知；或 T2 顺手补齐（各一行，成本极低）。
- status: open

### A-3
- id: A-3
- severity: low
- dimension: security
- subcategory: 静态析构顺序与 provider 跨单例调用（进程退出期理论竞态）
- file: services/data_collect/store/src/data_statistics.cpp
- line: 146-156（析构）、171（打印周期内调用 provider）
- evidence: `DataStatistics` 为 Meyers 单例（data_statistics.cpp:33），析构在 `mutex_` 下置 `running_=false` 再 join。若析构恰逢 RunLoop 处于打印周期（`wait_for` 300s 超时唤醒后、正在 `PullCollectorStats()`/`ReportWindow()` 中），析构线程会阻塞在 `mutex_` 上直至本窗打印结束，期间 provider 被调用一次；T3 后 provider 将转调 `DataCollection::GetInstance().QueryCollectorsStats()`（dev-design 3.4）。跨翻译单元/跨 .so 静态析构顺序未定义，若 `DataCollection` 单例先析构，Meyers 单例再入是未定义行为。T2 之前打印周期只访问自身数据，此跨单例调用为新增暴露面。
- impact: 触发窗口极窄（300s 周期中毫秒级打印段 × 进程退出时序），现网风险低；进程退出路径异常的最坏表现为一次 UB 调用或崩溃日志，无数据损坏面。
- recommendation: 接受为已知低风险并在 T2/T3 执行记录登记；如需彻底消除，可在 T3 provider lambda 内以 `std::weak_ptr`/静态存活标志保护（重于实际需要，不建议）；至少确保 T3 的 provider 实现不捕获栈引用。
- status: open

## 审查摘要

T2 实现与 dev-design 3.3 / 验收标准 4 逐条核对：provider 注入签名一致（data_statistics.h:52）、RunLoop 每窗口打印前经 provider 拉取且调用时仅持 `mutex_` 不持 `statsMutex_`（data_statistics.cpp:161/171-172，锁序 `mutex_`→`opMutex_`/`statsMutex_` 无环）、union 打印 recv=0 且不落框架计数表（ReportWindow 只读 eventStatsMap_，测试 :62 断言）、五字段全零跳过、打印后 exchange(0) 清零、四个 `Increment*`/EventStats/计数点未动，均符合设计。三份 stub 与真实头 md5 完全一致（1d2f325f7a6eb552afff61db5f67d8b5），BUILD.gn 注册正确（test/unittest/data_collect/BUILD.gn:293）。编译证据：最新构建（out/standard/build.log，11:27:05，晚于全部源文件最后修改 11:25:45）143 步全绿，含 9 处 data_statistics.o、data_statistics_test.o 与 SecurityGuardDataCollectSaTest LINK（期间 11:25:38 的 stringstream 编译错误已在最终代码以 `#include <sstream>` 修复）。3 条 findings 均为 low（A-1 未注册时日志格式与验收字面偏差需登记、A-2 fuzz mock 待 T3 同步、A-3 退出期理论竞态），无阻断性问题。另注：5 例单测为 ARM 交叉产物本机不可执行，与 T1 同需上机回归，建议随 T2 执行记录登记；测试文件未显式 `#include <mutex>` 与仓库既有惯例一致（ADSM 同模式编译通过），不列为 finding。

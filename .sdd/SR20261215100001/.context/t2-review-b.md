# Reviewer B 报告（T2）

- verdict: pass
- covered_dimensions: [performance, structure, readability, evolution]

## findings

### B-1

- id: B-1
- severity: low
- dimension: performance
- subcategory: 锁范围（statsMutex_ 持锁跨格式化与日志 I/O）
- file: services/data_collect/store/src/data_statistics.cpp
- line: 99-137
- evidence: `ReportWindow` 在 :99 取 `statsMutex_` 后，:101-109 构造 `std::set` 并集、:118-121 逐 eventId 四次 `exchange(0)`、:131-135 每行构造 `stringstream` + `lines[eventId] = ss.str()`（map 节点+字符串分配）+ `SGLOGI`（hilog I/O），全部在持锁区间内完成。而 `statsMutex_` 正是事件热路径锁：`GetOrInitEventStats`（:37-48）在每次 `Increment*` 调用中都获取该锁（:39）。
- impact: 窗口打印期间 `Increment*` 热路径被阻塞，阻塞时长 = 并集构建 + 全部行的格式化 + hilog 输出总时长。对比基线（旧 RunLoop 循环同样在 statsMutex_ 下逐行 `SGLOGI`），T2 未在性质上恶化，但确实加宽了临界区（set 节点分配、stringstream 分配、返回 map 插入均为新增持锁开销）。绝对影响受 300s 周期与有限 eventId 数量约束，量级为亚毫秒级/每 5min，属可接受。
- recommendation: 在 `statsMutex_` 下仅做并集收集与 `exchange(0)` 到局部快照（如 `vector<{eventId, 五字段}>`），释放锁后再格式化、打日志、构造返回 map。该重构同时把旧实现中本就在锁内的 SGLOGI I/O 移出，对热路径有净收益；改动约 10 行，可随 T3 一并处理或单独小改。
- status: open

### B-2

- id: B-2
- severity: low
- dimension: structure
- subcategory: provider 在 mutex_ 下调用的阻塞面与隐式持锁契约
- file: services/data_collect/store/src/data_statistics.cpp
- line: 158-174（调用点 ：171）；契约见 include/data_statistics.h:63-65
- evidence: `RunLoop` 在 :161 持 `mutex_`（unique_lock 贯穿循环体），:171 调用 `PullCollectorStats()` → `collectorStatsProvider_()`（:93）→ T3 将接入 `QueryCollectorsStats()`（取 `opMutex_` 并对各 dlopen 采集器 .so 做虚函数 `CollectStats` 调用）。`PullCollectorStats` 自身不加锁，依赖注释-only 的"调用方需持有 mutex_"契约。阻塞面核实：`mutex_` 的全部持有者为 `SetCollectorStatsProvider`（:82-86，ADSM 初始化一次性调用）、析构（:146-156）、RunLoop 等待/窗口段；`Increment*` 不触碰 `mutex_`，故跨 .so 调用持锁期间仅阻塞一次性注册与进程退出，实际影响可忽略。锁序 `mutex_ → opMutex_` 已核实无环（collector_manager/data_collect 侧无反向回调 DataStatistics 的路径），注释（include:63-64）已固化该推理。
- impact: 当前正确且有文档，但存在两点结构性弱点：① 跨 .so 未知时长调用发生在 `mutex_` 临界区内，若某采集器 `CollectStats` 挂死，析构将阻塞在 `mutex_` 上（与 opMutex_ 既有暴露面同级，非新增风险等级）；② "调用方持锁"契约无编译期/运行期防护，未来新增调用点漏持锁即构成 `std::function` 读写数据竞争。
- recommendation: 可选重构：在 `mutex_` 下将 `collectorStatsProvider_` 拷贝到局部变量后解锁，再调用局部拷贝（拷贝必须在锁下完成以避免与注册赋值的竞争）。该写法同时消除跨 .so 持锁暴露与隐式持锁契约，语义不变。亦可接受现状（影响有界、契约已注释、调用点唯一），留待后续演进。
- status: open

### B-3

- id: B-3
- severity: info
- dimension: evolution
- subcategory: 测试让步评估（std::map 返回与行字符串构造）
- file: services/data_collect/store/include/data_statistics.h
- line: 66-68（ReportWindow 声明）；data_statistics.cpp:172（`(void)` 丢弃）、:134（返回 map 构造）
- evidence: `ReportWindow` 返回 `std::map<int64_t, std::string>`（实际打印行），生产路径仅 `RunLoop` 一处 `(void)ReportWindow(collectRecv)` 丢弃（:172）；每打印行一次 map 节点 + string 分配仅服务单测断言（data_statistics_test.cpp:49/59 对整行格式做精确断言）。
- impact: 对照 dev-design 第 8 节（"RunLoop 打印逻辑可抽取为独立函数（如 ReportWindow()…）由周期循环调用，便于单测直接调用并断言合并打印行为"），返回行集合是"断言合并打印行为"的合理落地——无该返回值则需引入日志捕获设施才能验证验收 4/7 的行格式与并集/跳过语义。开销发生在 300s 周期、仅打印行数量级，量级可忽略。结论：非测试过度让步，属设计文档明示许可的可测试性抽取。
- recommendation: 无需改动；记录该评估结论供后续参考。替代方案（void 返回 + 独立纯格式化函数供测）复杂度相当但削弱"打印了哪些行"的可断言性，不推荐。
- status: open

## 审查摘要

T2 实现整体质量良好：热路径 `Increment*` 完全未动（仍为 atomic，仅经 `GetOrInitEventStats` 取 statsMutex_，属基线行为）；provider 拉取发生在取 statsMutex_ 之前，符合 dev-design 3.3 锁序约束；交换(0)先于五零判断，reset 语义与基线一致；仅采集器侧增量不落 `eventStatsMap_`，框架计数表不因采集器 eventId 而增长。结构上 ReportWindow/PullCollectorStats 职责拆分清晰、私有放置合理、注释解释了锁序推理（含 `mutex_ → opMutex_` 无环论证），命名与仓库风格一致；三份 stub 影子头经 diff 验证与生产头字节级一致，三个编译 data_statistics.cpp 的测试 target（SaTest/DatabaseManagerTest/DataCollectTest 经各自首位 include 目录）取到的均为同步后的头，ODR 安全。evolution 方面接口尺寸正确：`SetCollectorStatsProvider(std::function)` 恰好满足 T3 lambda 注册需求，无多余旋钮（无反注册/优先级/上下文参数），未过度设计。遗留 3 条非阻断 finding（2 low + 1 info），核心为 statsMutex_ 临界区宽度（B-1）与 mutex_ 下跨 .so 调用的可选收紧（B-2），均可随后续小改或按现状接受；RunLoop 两行接线（pull+report）未被单测直接驱动，系 dev-design 第 8 节明示的取舍，且 T3 端到端用例将覆盖注册→拉取链路。

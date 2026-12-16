# Reviewer A 报告（T1）

- verdict: pass
- covered_dimensions: [requirements, security, evolution]
- 变更核对：`git diff` sha256 = `0e7b80b0bd4aa6e531271580becfffc1f8934e59c09d130a7b9e7721457143c8`，与工作单 validated_code_digest 一致；审查基于该 diff 全量内容。

## findings

无。

以下为支撑 pass 结论的关键验证证据（非 finding）：

1. requirements —— 设计符合性（对照 dev-design.md 3.1/3.2 与验收 2、3）
   - 3.1：`interfaces/inner_api/collector/include/i_collector.h:39` 追加 `virtual std::unordered_map<int64_t, uint64_t> CollectStats() { return {}; }`，位于类末尾（IsStartWithSub 之后），签名、内联默认实现、返回空 map 与设计逐字一致；:19-20 补 `<cstdint>`/`<unordered_map>` 满足头文件自包含。
   - 3.2：`services/collector_manager/src/data_collection.cpp:534-549` `QueryCollectorsStats()` 在 `opMutex_` 下遍历 `eventIdToLoaderMap_`、跳过 `CallGetCollector()` 为空的项（:541-545）；:551-565 `MergeCollectorsStats()` 以 `std::set<ICollector*>` 按实例去重、每实例仅调一次 `CollectStats()` 并按 eventId 聚合（`stats[eventId] += count`），与设计"FetchAndReset 语义必须去重"的约束一致。
   - 验收 2：单测 `CollectStats01`（test .cpp:682-688）覆盖默认实现返回空 map；未 override 的既有路径不受影响——仓内其他 ICollector 实现者（test/fuzztest/security_collector/securitycollector_fuzzer/securitycollector_fuzzer.cpp:111 TestCollector）无需改动即源码兼容。
   - 验收 3：聚合（MergeCollectorsStats01，:706-719）、实例去重（MergeCollectorsStats02，:721-730）、空 map（QueryCollectorsStats01/02，:690-704）均已覆盖；任务承诺的 4 类用例全部交付且超出（共 6 例）。
   - 去重逻辑单测落在 `MergeCollectorsStats` 层而非 `QueryCollectorsStats` 层属合理分解：`LibLoader::CallGetCollector()` 需真实 dlopen/dlsym（lib_loader.cpp:62-76），单测桩无法向 `eventIdToLoaderMap_` 注入活实例，遍历+跳空路径已由 QueryCollectorsStats01/02 覆盖。

2. security —— dlopen 边界调用与输入信任
   - `CollectStats()` 虚调用经 dlopen 边界执行，发生在 `opMutex_` 临界区内（data_collection.cpp:538-546），与 `CloseLib()` 的 dlclose（:294-303，先取 opMutex_）互斥，防止统计拉取期间 .so 被卸载——对齐 data_collection.h:73-76 既有锁约定，与 QuerySecurityEvent/BatchQuery 既有模式一致。
   - `CallGetCollector()` 对空 handle 有显式空指针防护（lib_loader.cpp:65-68），不存在 `dlsym(NULL,…)` 误查全局符号面的风险；空指针项在 :542 被跳过。
   - 无新增外部输入、无敏感数据：`QueryCollectorsStats` 无参数，日志仅输出条目数（data_collection.cpp:547，`%{public}zu`，计数非敏感）；不涉及鉴权/越权面变化。

3. evolution —— 接口追加与 stub 头一致性
   - vtable 二进制兼容性：接口末尾追加虚函数不保证 vtable ABI 兼容（源码兼容 only），该风险已由设计文档明确确认并接受（dev-design.md:16、:40"整镜像同版本编译（本项目满足）"）；追加位置在类末尾，为该约束下的最优落位。仓内全部 ICollector 使用者随镜像同版本编译，无单独分发旧 ABI 件的证据。
   - 内联默认实现 vs 既有 out-of-line 模式：既有默认虚函数（Subscribe/Query/IsStartWithSub 等）在 frameworks/common/collector/src/i_collector.cpp 定义并经 sg_collector_sdk.map:27-31 导出；本函数采用头文件内联体（设计 dev-design.md:46 明确选择），弱符号在所需 TU 内就地生成，无未导出符号导致链接失败的问题，验证成立。
   - 符号导出：`DataCollection::*` 通配已在 services/collector_manager/security_collector_manager.map:21 导出（该 map 由 services/collector_manager/BUILD.gn:20 version_script 引用，DataCollection 编入此 .so），`QueryCollectorsStats` 无需改 map，符合验收 1。
   - 测试 stub 头同步：test/unittest/security_collector/data_collection/include/data_collection.h:49/:70 与真实头两个新声明签名一致、类内位置对应（stub 沿用全方法 virtual 的既有桩模式）；`DataCollectionTest` target（test/unittest/security_collector/BUILD.gn:189-210）include 顺序使 data_collection.cpp 与测试同用 stub 头且 `i_collector.h` 解析到真实接口头（含 CollectStats），`StatsCollector` 的 override 可有效验证 vtable 对齐。stub 未补 `<cstdint>` 无影响：其包含链（lib_loader.h → i_collector.h:19）已传递提供所需类型，且原 stub 头此前已使用 int64_t 编译通过。
   - 范围纪律：diff 仅含声明的 5 个文件，未触碰设计标注"维持现状不动"的计数点，未提前实现 T2/T3 范围（DataStatistics/ADSM 未动）。

## 审查摘要

实际审查范围为 `git diff` 全部 5 个文件（i_collector.h、data_collection.h/.cpp、测试 stub 头、测试 .cpp，共 +120 行），并取证 lib_loader.cpp（空 handle 防护）、security_collector_manager.map 与 services/collector_manager/BUILD.gn（version_script 导出）、test/unittest/security_collector/BUILD.gn（include 顺序与 stub 编译面）、fuzz 仓内 ICollector 实现者（默认实现兼容）及四份权威文档。实现与 dev-design.md 3.1/3.2 及验收标准 2、3 逐条对应，锁约定、实例去重、符号导出、stub 同步、仓内既有子类兼容均有代码级证据支撑；vtable ABI 约束为设计文档明确确认的整镜像同版本编译前提，无实现偏离。三个维度均未发现需要整改的问题，verdict 为 pass，findings 数量为 0。

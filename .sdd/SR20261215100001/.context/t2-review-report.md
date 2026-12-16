# T2 语义 Review 合并报告

- schema_version: 1
- task_id: T2
- validated_code_digest: sha256:dec3e87d5fc2697ed0627eb0ccf3b65d1202ebb2cd420b43229aa475a2233252
- verdict: fail（6 条 finding：3 low 修复、1 low 登记、1 low 拒绝、1 info 无需处置）
- reviewers:
  - reviewer-a: completed，报告 `.context/t2-review-a.md`（pass，3 findings）
  - reviewer-b: completed，报告 `.context/t2-review-b.md`（pass，3 findings）
- covered_dimensions: [requirements, security, evolution, performance, structure, readability]
- applied_extension_rule_ids: []

## findings（合并去重后）

### A-1 · low · requirements · "打印与现状完全一致"字面歧义

- file: services/data_collect/store/src/data_statistics.cpp:132-133
- evidence: provider 未注册时打印行仍带 collectRecv=0 字段，与验收 4"打印行为与现状完全一致"字面冲突（语义一致、格式新增字段）。
- impact: 验收口径歧义；若按字面切回 4 字段格式，同一日志将出现两种格式。
- recommendation: 登记设计口径注记而非改码。
- status: fixed（dev-design.md 3.3 已补口径注记：行为一致指节奏/清零/跳过语义，collectRecv 字段常驻、未注册恒为 0）

### A-2 · low · evolution · fuzz mock 存根漏同步

- file: test/fuzztest/mock/data_statistics/data_statistics.h
- evidence: T2 只同步了 3 处单测 stub，漏了 fuzz mock 完整替身（datacollectmanagerserviceclib_fuzzer / datacollectmanagerservice_fuzzer 两个目标使用）；T3 在 ADSM 调 SetCollectorStatsProvider 后必现编译失败。
- impact: T3 编译阻断。
- recommendation: fuzz mock 补 no-op SetCollectorStatsProvider。
- status: fixed（mock 头与 .cpp 均已补 no-op 实现）

### A-3 · low · security · 退出期跨单例理论竞态

- file: services/data_collect/store/src/data_statistics.cpp:98-107（RunLoop）
- evidence: 静态析构恰逢打印周期时，provider 内部转调 DataCollection 单例，跨单例析构顺序未定义（理论窗口：进程退出与 5min 打印边界重合）。
- impact: 理论性退出期 UB；现网 SA 为进程级生命周期、kill 退出，实际不触发优雅析构链。
- recommendation: 登记说明，不改码（dtor 先在 mutex_ 下置 running_=false 再 join，窗口内持锁执行完毕，竞态面已收敛到跨单例析构顺序）。
- status: rejected（登记风险说明：T3 接线后若需彻底消除，可在 ADSM 析构处反注册 provider，属后续增量）

### B-1 · low · performance · ReportWindow 锁内做格式化与 IO

- file: services/data_collect/store/src/data_statistics.cpp:99-137
- evidence: statsMutex_ 是 Increment* 热路径共用锁，原实现持锁跨 set 构建、stringstream 格式化、SGLOGI 与返回 map 插入。
- impact: 每 5min 一次的亚毫秒级热路径阻塞（低危但可消除）。
- recommendation: 锁内仅快照+exchange(0)，格式化打印移锁外。
- status: fixed（重构为锁内 WindowStats 快照、锁外格式化/打印/返回）

### B-2 · low · structure · provider 在 mutex_ 下调用

- file: services/data_collect/store/src/data_statistics.cpp:70-77
- evidence: provider 调用（跨 .so 虚函数 + DataCollection opMutex_）发生在 RunLoop 持 mutex_ 期间。
- impact: 阻塞面经核实仅一次性注册与窗口打印（µs-ms/5min）；锁序 mutex_ → opMutex_ 无环且已注释固化。
- recommendation: 可选重构为锁下拷贝 std::function 后解锁调用。
- status: rejected（现行结构与原 RunLoop"整循环持锁"设计一致，解锁/重锁引入唤醒竞态复杂度，收益可忽略；保留注释契约）

### B-3 · info · evolution · 可测试性抽取评估

- evidence: std::map 返回与行字符串构造对照 dev-design 第 8 节为设计明示许可的可测试性抽取，非测试过度让步。
- status: 无需处置

## 审查摘要

合并打印、union 打印不落表、五字段全零跳过、窗口清零保持、锁序约束均符合 dev-design 3.3 与验收 4；三份单测 stub 与生产头字节级一致；热路径 Increment* 未受影响；A-2 fuzz mock 补齐后 T3 接线无编译阻断；A-3 登记为理论退出期风险说明。

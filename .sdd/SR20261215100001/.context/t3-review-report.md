# T3 语义 Review 合并报告

- schema_version: 1
- task_id: T3
- validated_code_digest: sha256:109fed59ad0ef52ba94605f5cb25e12c9a4d39befa682a7d2d64d1920d1bb0c9
- verdict: fail（3 条 finding：1 low 修复、1 low 登记接受、1 info 记录）
- reviewers:
  - reviewer-a: completed，报告 `.context/t3-review-a.md`（pass，1 finding）
  - reviewer-b: completed，报告 `.context/t3-review-b.md`（pass，2 findings）
- covered_dimensions: [requirements, security, evolution, performance, structure, readability]
- applied_extension_rule_ids: []

## findings（合并去重后）

### A-1 · low · requirements · 单例 mock 期望泄漏

- file: test/unittest/data_collect/sa/data_statistics_test.cpp:110
- evidence: 单例 mock 上 `WillOnce` 精确一次期望，若测试进程存活 >300s，DataStatistics 统计线程周期拉取会消费/触发未期望调用，产生无法归因的伪失败。
- impact: 慢环境（真机/CI）长时间运行 SaTest 时可能伪失败。
- recommendation: 用例末尾 `Mock::VerifyAndClearExpectations`。
- status: fixed（已补 VerifyAndClearExpectations）

### B-1 · low · performance · 统计线程启动时机提前

- file: services/data_collect/sa/acquire_data_subscribe_manager.cpp:115-118
- evidence: T3 使 DataStatistics 单例（含 300s 统计线程）启动时机从"首个事件到达"提前到"ADSM 构造（SA 启动）"，零事件设备新增常驻空转线程（每 5min 唤醒一次）。
- impact: 设计内代价，量级可忽略；拉模式窗口对齐本身依赖统计线程常驻。
- recommendation: 接受，登记说明。
- status: rejected（接受设计代价，登记于执行记录；线程为 ffrt::thread 定时唤醒，空窗零计数时打印为空操作）

### B-2 · info · evolution · provider 单槽覆盖语义

- evidence: provider 为覆盖式单槽；当前全仓唯一注册方（ADSM，Meyers 单例构造一次），多采集器聚合已在 T1 聚合层闭环、无需多 provider。
- impact: 无（演进边界：第二注册方出现时需改 append 语义）。
- status: 记录，无需处置

## 审查摘要

注册位置（dlopen 后构造函数尾部）、无捕获 lambda 转调、IncrementRecv 不动均符合 dev-design 3.4 与验收 5；magic-static 初始化 + mutex_ 保护无竞态；跨 .so 符号与既有 SubscribeCollectors 同机制可解析；端到端用例经 EXPECT_CALL 反向验证接线真实生效；mock/fuzz 四份 data_statistics.h 一致，10 个 fuzz 目标编译无阻断。

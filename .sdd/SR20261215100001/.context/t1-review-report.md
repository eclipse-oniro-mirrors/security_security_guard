# T1 语义 Review 合并报告

- schema_version: 1
- task_id: T1
- validated_code_digest: sha256:0e7b80b0bd4aa6e531271580becfffc1f8934e59c09d130a7b9e7721457143c8
- verdict: fail（2 条 low finding，均可处置）
- reviewers:
  - reviewer-a: completed，报告 `.context/t1-review-a.md`（pass，0 findings）
  - reviewer-b: completed，报告 `.context/t1-review-b.md`（pass，2 findings）
- covered_dimensions: [requirements, security, evolution, performance, structure, readability]
- applied_extension_rule_ids: []（仓库无 AICodingGuidelines task-dev 扩展章节）

## findings（合并去重后）

### B-1 · low · evolution · 接口契约未固化

- file: interfaces/inner_api/collector/include/i_collector.h:37
- evidence: 实例去重正确性依赖 ext 侧 `GetCollector()` 工厂返回稳定单例；当前注释只声明了 FetchAndReset 语义与"同实例每窗口至多调用一次"，未声明宿主按 ICollector 指针去重、实例不稳定将导致统计静默丢失的前置契约。
- impact: ext 实现若每次返回新实例，QueryCollectorsStats 去重失效、CollectStats 增量被新实例清零吞掉，统计静默归零且无告警。
- recommendation: 在 i_collector.h 接口注释固化"实现方须保证 GetCollector 工厂返回稳定实例"契约。
- status: fixed（已补接口注释）

### B-2 · low · readability · 测试命名违反 spec.md 测试用例规范

- file: test/unittest/security_collector/data_collection/src/data_collection_test.cpp:682-738
- evidence: spec.md「C++语言测试用例规范」明确"用例名体现出该用例的测试意图，避免只是简单的被测方法名+编号"；新增 6 个用例命名为 CollectStats01/QueryCollectorsStats01 等方法名+编号模式。
- impact: 用例意图不可读，回归时无法从用例名定位行为契约。
- recommendation: 按意图重命名 6 个用例（本次新增用例重命名；仓内存量用例命名不在本任务范围，不顺手重构）。
- status: fixed（已按意图重命名）

## 审查摘要

实现与 dev-design.md §3.1/§3.2/§6 验收标准 2、3 逐项一致；CollectStats 虚调用在 opMutex_ 内执行与 dlclose 互斥；vtable ABI 风险为设计文档确认的整镜像同版本编译前提；`DataCollection::*` 通配导出覆盖新符号，无需改 map；性能专项（锁范围/锁序、dlsym 周期放大、拷贝开销）无问题；stub 影子头两处声明已同步。Reviewer 双 pass，2 条 low 均已裁决成立并处置。

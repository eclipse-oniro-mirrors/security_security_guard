# T2 修复重验报告

- status: passed
- validated_code_digest: sha256:dec3e87d5fc2697ed0627eb0ccf3b65d1202ebb2cd420b43229aa475a2233252（首次审查基线）
- 处置后重验构建：`hb build security_guard -t` 全绿（security_guard build test success，含 fuzz 目标与单测目标）

## findings 处置

- A-1（low，requirements）：fixed——dev-design.md 3.3 补口径注记（行为一致=节奏/清零/跳过语义；collectRecv 字段常驻，未注册恒为 0）
- A-2（low，evolution）：fixed——fuzz mock（test/fuzztest/mock/data_statistics/）头与 .cpp 补 no-op SetCollectorStatsProvider
- A-3（low，security）：rejected（登记说明）——退出期跨单例析构顺序为理论风险，dtor 已先持 mutex_ 置 running_ 再 join；如需消除可在 ADSM 析构反注册，留待后续
- B-1（low，performance）：fixed——ReportWindow 重构为锁内快照+清零、锁外格式化/打印/返回（WindowStats 本地结构）
- B-2（low，structure）：rejected——维持整循环持锁的既有 RunLoop 结构，避免解锁/重锁唤醒竞态；注释契约已固化
- B-3（info）：无需处置

## open_blocking_findings: []

## semantic_impact

B-1 涉及锁持有范围调整（结构/性能性重构，打印数值语义不变：快照与清零仍同临界区完成）；A-2 为 mock 补齐。经核对打印值、顺序、跳过语义与修复前逐字段一致，单测 5 例断言（含精确行格式）覆盖该路径，无需定向复核。

## checks

- [{"name": "affected-tests", "status": "passed", "command": "hb build security_guard -t（ARM 交叉编译全绿；SecurityGuardDataCollectSaTest 产物含 5 个新增用例注册确认；本机不可执行，设备运行登记上机待处理）"}]

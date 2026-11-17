# Helmet 响应策略不变量实验

针对 vendored Helmet（v8.3.0，上游提交 `e91d88f`）的**可重复运行的安全回归实验**。
实验在进程内构造真实的 HTTP 请求与响应，观察中间件最终产生的头部、重复字段和异常，
而不是比较配置对象。

## 目标与边界

- 检查响应安全策略在**不同请求和中间件组合**下是否保持一致。
- 严格区分两类不变量来源：
  - **库契约（`LC-*`，provenance = library）**：来自 Helmet 自身的公开契约
    （README、各中间件 README、源码校验逻辑、上游测试）。
  - **接入方安全要求（`IS-*`，provenance = integrator）**：集成方对**最终响应**
    的要求，在所有后置中间件执行之后评估。
- **有意关闭某项策略（选项 `false`）是合规行为，绝不算作漏洞。** 预言机将其编码为
  “该头必须缺席”并断言为通过。
- 不构造外部扫描器、不新建管理页面、不把实验缺陷当作上游漏洞。

## 运行方式

```bash
# 完整实验（生成 report.json 与 replay/ 材料）
node node_modules/tsx/dist/cli.mjs experiment/src/runner.ts

# 单元/端到端测试（47 个，node:test）
node node_modules/tsx/dist/cli.mjs --test experiment/test/*.test.ts

# 回放某个最小失败样本
node node_modules/tsx/dist/cli.mjs experiment/src/replay.ts experiment/out/replay/<id>.json
```

可调环境变量（默认即可零参数运行）：

| 变量                    | 默认             | 含义                   |
| ----------------------- | ---------------- | ---------------------- |
| `EXPERIMENT_SEED`       | `24301`          | 无符号 32 位随机种子   |
| `EXPERIMENT_FUZZ`       | `8`              | 种子化 fuzz 样本数量   |
| `EXPERIMENT_OUT`        | `experiment/out` | 输出目录               |
| `EXPERIMENT_TIMEOUT_MS` | `2000`           | 单样本墙钟上限         |
| `EXPERIMENT_MEM_MB`     | `512`            | 单样本 RSS 上限（MiB） |

## 目录结构

```
experiment/
├── package.json          # 仅依赖仓库已有的 tsx，运行只用 Node 内置模块
├── src/
│   ├── rng.ts            # 可固定种子的 mulberry32 随机源 + 每请求确定性 token
│   ├── contract.ts       # 不变量目录 + 独立实现的契约预言机 predict()
│   ├── types.ts          # 样本、追踪、违例、指标的数据模型
│   ├── matrix.ts         # 有限配置/请求矩阵（锚点样本 + 种子化 fuzz）
│   ├── factory.ts        # 由序列化样本重建 Helmet 链与破坏型测试中间件
│   ├── harness.ts        # 进程内真实 HTTP 执行器、检查点、资源边界与清理
│   ├── invariants.ts     # LC-*/IS-* 评估引擎（按阶段归因）
│   ├── shrinker.ts       # ddmin 缩减（配置/请求/中间件三轴，缩减后必重跑）
│   ├── redact.ts         # 随机值与请求敏感信息脱敏
│   ├── reporter.ts       # 机器可读报告与可导入回放材料
│   ├── replay.ts         # 回放加载器（签名不一致则非零退出）
│   └── runner.ts         # 主编排
├── test/                 # 47 个 node:test 测试
└── out/                  # 运行产物（report.json、replay/）
```

## 不变量目录（摘要）

库契约（library）：

| ID    | 含义                                           | 阶段    |
| ----- | ---------------------------------------------- | ------- |
| LC-01 | 默认 `helmet()` 产生与文档完全一致的默认头集合 | library |
| LC-02 | 启用策略恰好一个头；`false` 关闭的策略不产生头 | library |
| LC-03 | 库阶段头值与静态配置预言机一致                 | library |
| LC-04 | `reportOnly` 只写 Report-Only 头，不写强制头   | library |
| LC-05 | 动态指令值逐请求求值，不跨请求泄漏             | library |
| LC-06 | 非法配置在构造期以明确错误抛出                 | build   |
| LC-07 | 共享 options 对象不被构造或运行改写            | build   |
| LC-08 | 每个中间件恰好调用一次 `next()`，链正常终止    | library |
| LC-09 | `xPoweredBy` 移除已存在的 X-Powered-By         | library |

接入方要求（integrator，评估最终响应）：

| ID    | 含义                                              |
| ----- | ------------------------------------------------- |
| IS-01 | 最终响应保留每个启用的策略头（后置代码不得删除）  |
| IS-02 | 最终策略头单值，无重复头部字段                    |
| IS-03 | 最终头值等于 Helmet 的产出（不得被后置削弱/覆盖） |
| IS-04 | 最终响应不出现计划外的额外安全策略头              |

每条不变量在 `contract.ts` 中都记录了契约依据（basis）和来源出处。

## 关键设计如何对应需求

1. **真实执行而非配置比较**：`harness.ts` 在回环网卡上用 `node:http` 发起真实请求，
   经过真实 `ServerResponse`，用 `res.getHeaderNames()`/`getHeader()` 捕获库阶段检查点，
   用客户端 `res.rawHeaders` 捕获线上传输真值，重复头以数组保留。
2. **请求交错与隔离**：每个样本的多个请求用 `Promise.allSettled` 并发打到**同一个共享
   中间件实例**；动态 nonce 由（种子，稳定请求 id）派生，同 id 可复现、跨 id 必不同。
3. **共享配置不改写**：运行前后对 options 做 JSON 快照比对（LC-07）。
4. **后置中间件不被误认作库结果**：检查点分 `library` 与 `integrator` 两阶段；
   破坏型中间件造成的违例一律归因 integrator，库阶段 `LC-*` 保持绿色。
5. **失败到达阶段 + 不复用旧成功响应**：每个请求带独立关联 id，响应回带同 id 校验，
   不匹配即判 error；违例记录阶段。
6. **运行/内存边界 + 超时与异常可区分**：每样本墙钟上限与 RSS 上限；挂起中间件产生
   `timeout`，抛错/5xx 产生 `error`，二者是不同的 `result` 枚举。
7. **无残留**：关闭 server、销毁全部 socket 与 client agent，运行后普查活动句柄与
   定时器，确认无监听端口、句柄数回到基线。
8. **自动缩减且保持同种失败**：`shrinker.ts` 用 ddmin 在配置项、请求差异、中间件顺序
   三轴缩减；每个候选都**重新执行**，只有失败签名（不变量 id@阶段 集合）不变才接受，
   否则回退；最后再做一次确认运行。
9. **可导入回放 + 精确差异 + 机器可读报告**：`out/replay/*.json` 自包含、已脱敏；
   `report.json` 含种子、版本、上游提交、运行时、逐条预期/实际差异与资源普查。
10. **脱敏**：nonce/哈希/Bearer/口令字段等被占位符替换并保留结构；请求头采用白名单。

## 检测链自检（sabotage）

`factory.ts` 内置四个**仅用于测试**的破坏型中间件（位于测试代码，绝不进入上游库），
分别触发 IS-01/02/03/04，且都被正确归因到 integrator 阶段并能被缩减、回放复现。
所有正常组合（默认/自定义/动态/关闭/报告模式/非法配置/挂起/8 个 fuzz）均零误报。

## 已知限制（同时写入 report.json）

- 上游 `project-setups` 打包测试被排除：本机缺少原生 node-zopfli 与 Visual Studio C++
  工具链；该限制只影响打包验证，不影响中间件运行时行为。上游核心基线仍为 120 通过。
- fuzz 仅从文档化的公开选项值域取值，不是面向任意头字节的语法 fuzzer。
- 序列化产物中的动态指令函数以标记 `__FN__` 表示，由 `factory.ts` 依据种子重建。

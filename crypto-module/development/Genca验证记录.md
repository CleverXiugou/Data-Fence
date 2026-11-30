# API-01 Genca 单服务选举模拟与验证记录

本次将按时间轮值的 Genca 替换为可信逻辑 AA 的选举状态机。配置由接口提交，数据库保存运行状态；不再读取 `DACF_CA_AUTHORITIES`、`DACF_CA_GENESIS_TIME` 或 `DACF_CA_TERM_SECONDS`。Term 是选举轮次，时间用于驱动随机超时与心跳，不是按天轮换的任期长度。

## 与图片流程的对应

| 图片要求 | 实现与证据 |
| --- | --- |
| 初始全部为 AA，Term=0 | init 响应中所有节点 role=AA、term=0、CA=null |
| 100–500ms 随机选举超时 | 每个节点独立抽取截止时间，超时后进入 candidate |
| 候选者任期加一，自投一票 | candidate 事件及节点 term、voted_for、votes 可观察 |
| 同任期每个 AA 只能投一票 | 保存 voted_for；恢复、同任期心跳均不清除已有投票 |
| 过半票当选 | 门槛为 floor(N/2)+1；elected 事件返回投票者名单 |
| 分票后重新选举 | 同时超时先全部自投，再收投票请求；无人过半时等待新的随机超时 |
| CA 心跳使其他节点保持 AA | 每次心跳重新设置在线 AA 的选举截止时间 |
| CA 故障后重选 | set-online=false 停止参与；剩余节点超时并进入更高 Term |
| 更高任期使旧 CA 退位 | 故障 CA 恢复后接收当前 CA 心跳，按更高 Term 退为 AA |

图片中“低任期请求使节点投自己”采用拒绝旧请求、超时后递增任期再自投的规则，避免在同一个任期重复投票。随机超时可能碰撞，由分票重试保证可继续选举；不承诺随机抽取结果绝对互不相同。

## 接口范例

服务运行后，所有请求均发送到 `POST /v1/algorithm/genca`，使用 `Content-Type: application/json`。

首次初始化名单和参数：

```json
{
  "action": "init",
  "authorities": ["AA1", "AA2", "AA3"],
  "time": 0,
  "election_timeout_min_ms": 100,
  "election_timeout_max_ms": 500,
  "heartbeat_interval_ms": 50
}
```

初始响应的关键字段：`CA=null, term=0, quorum=2`。服务运行时会自动计时并选举；等待一个随机超时后查询状态即可。下面保留旧版 `advance` 请求，供确定性演示和兼容测试使用：

```json
{"action":"advance","time":1000}
```

成功当选时，响应示意为 `CA="AA3", term=1`，并包含 elected 事件和投票者名单。实际候选者随机产生，普通 API 请求不保证名称固定。

模拟当选 CA 故障（authority 必须使用上次返回的 CA）：

```json
{"action":"set-online","authority":"AA3","online":false}
```

继续选举：

```json
{"action":"advance","time":2000}
```

例如选出 `CA="AA2", term=2`。恢复原 CA：

```json
{"action":"set-online","authority":"AA3","online":true}
```

此时 AA3 应为 `role="AA"`，而当前 CA 仍是 AA2。查询状态无需 time：

```json
{"action":"status"}
```

## 可复现的 HTTP 演示

在项目根目录执行；使用临时数据库，不修改已有服务状态。演示脚本在本地注入固定随机源以获得稳定输出；正式 API 不接收随机种子。

```bash
conda activate charm
python -B -m development.demo_genca
```

本次实际输出：

```text
init       time=0    CA=None term=0 quorum=2 available=True
advance    time=1000 CA=AA3  term=1 quorum=2 available=True
  elected: AA3; term=1; votes=['AA3', 'AA1', 'AA2']
set-online time=1000 CA=None term=1 quorum=2 available=True
advance    time=2000 CA=AA2  term=2 quorum=2 available=True
  elected: AA2; term=2; votes=['AA2', 'AA1']
set-online time=2000 CA=AA2  term=2 quorum=2 available=True
advance    time=3000 CA=AA2  term=2 quorum=2 available=True
```

## 正确性测试

执行环境：`/home/lzhu/miniconda3/envs/charm/bin/python`。完整命令：

```bash
python -B -m unittest -v \
  development.test_ca_governance development.test_genca \
  development.test_algorithm_api development.test_http_api \
  development.test_database_storage development.test_plaintext_inputs \
  development.test_dacf_errors development.test_web_demo
```

最新实际结果：`Ran 108 tests — OK`。新增的首次运行测试还检查无 `gp` 的空库、选举前实例化被拒绝、CA 当选后实例化、首次全局初始化、三个 AA 分别初始化、密钥生成及加解密。其余测试覆盖随机超时、心跳稳定领导者、分票重试、每任期一票、故障与恢复、多数派丢失与恢复、配置与请求校验、重启恢复及数据库提交失败不污染内存状态。随机模拟覆盖 20 个随机种子的多轮选举，检查同任期不出现不同 CA。

兼容性测试验证首次参数建立后经历故障换届及服务重启，`gp` 不变化且旧密文仍可解密。原八个接口的历史契约在兼容模式回归中全部通过；新状态库按选举优先的步骤测试。语法检查和 `git diff --check` 均通过。

## 实现边界

这里是单服务内的状态机模拟：在线节点之间的消息即时送达，服务后台任务按真实单调时钟触发选举与心跳；`advance` 仅保留为手动测试入口。重启后恢复已保存的逻辑截止时间，不计入停机时间。没有独立 AA 进程、真实网络故障检测、日志复制、网络分区或真实 Raft 集群。状态保存在 meta.ca_simulation；名单在初始化后固定，不能在一次模拟中任意替换。

新状态库在服务启动时没有 `gp`；必须先选出 CA，再调用 API-02 实例化，由当前 CA 状态下的 API-03 首次生成 `gp`，各 AA 才可分别调用 API-04。已有数据库中的 `gp` 保留，不重新生成。接口路径和成功响应结构保持不变，但新库在步骤不满足时会返回 `409`。服务保存首次操作时的 CA 名称，不认证真实调用者身份，也不限制已有 `gp` 的查询。

图片所述“任意权威无法恢复用户密钥”并非选举机制能保证的性质。当前主私钥仍由原服务集中管理，密码协议与主私钥分布未改动，不能据此宣称已实现图片中完整的多权威安全方案。

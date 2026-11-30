# DACF 算法接口文档

提供九个算法接口，API-01 为中央权威选举模拟。Python 参数参考见 [`development/参数说明.md`](development/参数说明.md)。

算法主文件和生产 HTTP 入口均为 `DACF.py`，类名为 `DACF`，使用 `from DACF import DACF`；ASGI 服务通过 `uvicorn DACF:app` 启动。

当前适配状态：算法实现、持久化 HTTP 服务和 `DACF:app` 部署入口均已集中到 `DACF.py`。
本文按执行顺序说明 Genca 和原有八个接口（六个算法接口、两个密钥生命周期接口）。

### HTTP 参数如何对应算法参数

HTTP 调用方只传下表的业务输入。`gp`、机构密钥、数据库路径由服务端管理；Python 同进程算法的函数签名保持原样，由 HTTP 层补齐这些内部参数。

| HTTP 接口        | 调用方传入                                                  | 服务端构造或从数据库读取                      |
| -------------- | ------------------------------------------------------ | --------------------------------- |
| API-01 中央权威选举 | action；初始化时传 AA 名单和可选超时参数，后续传在线状态或查询状态 | 单服务内 AA 选举状态、实时超时、自动心跳及持久化状态 |
| API-02 实例化     | 无参数，不发送请求体                                             | 当选 CA 后创建 DACF 实例，后续复用              |
| API-03 全局参数    | 无参数，不发送请求体                                             | 当选 CA 首次调用时创建 gp，后续读取同一套 gp        |
| API-04 属性权威初始化 | name                                                   | gp、群对象和算法实例                       |
| API-05 私钥签发    | gid、attributes、time                                    | gp、已建机构的 authMskChain             |
| API-06 混合加密    | DO_id、policy_str、plaintext 或 data_base64，文件可附 filename | gp、groupObj、scheme、pks、数据库路径      |
| API-07 混合解密    | user_key、hybrid_ct（四项，见接口七输入表）                         | gp、groupObj、scheme、SM4 数据库与临时输出路径 |
| API-08 密钥更新    | gid、attributes、time                                    | gp、已建机构的 authMskChain             |
| API-09 密钥撤销    | gid、attributes、time                                    | gp、已建机构的 authMskChain             |

本版仍是有状态的 HTTP 服务。`authMskChain`、`pks` 等从已建机构记录加载，避免每次请求重复传输主私钥；接口七直接使用请求携带的私钥和密钥密文，从配置的数据库读取 SM4 数据。需要直接指定全部 Python 对象时，使用 [参数说明](development/参数说明.md) 中的同进程算法调用。切换参数集需要独立状态目录，不能在已有密钥的数据库中覆盖 gp。

## 接口一：中央权威选举模拟 Genca（API-01）

### 接口作用

在单服务内模拟可信逻辑属性权威 AA 的领导者选举，返回当前可用中央权威 CA。新状态库的顺序为：API-01 选举 CA → API-02 实例化 → CA 调用 API-03 首次创建 `gp` → 名单中的各 AA 分别调用 API-04 初始化 → API-05 生成用户密钥 → API-06 加密 → API-07 解密。初始所有节点为 `AA`，`term=0`，`CA=null`。AA 超时后成为 `candidate`，任期加一并自投一票；同任期每个 AA 只投一票，过半票当选。分票后等待新超时重试。CA 定时发送心跳，故障后其余 AA 可在更高任期重选，旧 CA 恢复时退为 AA。健康 CA 不按固定秒数轮换；`term` 表示选举轮次。少于多数节点在线时不返回可用 CA。

### 请求方式与路径

```http
POST /v1/algorithm/genca
Content-Type: application/json
```

四种动作共用该路径，以请求体的 `action` 区分。

### 调用方/权限

通常由可信系统管理后台调用。接口本身没有增加 CA 身份校验；`set-online` 仅改变模拟状态，不禁用原有密钥签发接口。

### 接口输入

各动作只接受下表列出的字段；多余字段或缺少必填字段均返回 `422`。

| 动作 `action` | 参数 | JSON 类型 | 是否必填 | 含义及约束 |
| --- | --- | --- | --- | --- |
| `init` | `authorities` | string[] | 是 | 2–64 个不重复 AA 名称，名称为 1–128 位字母、数字、下划线、连字符或点号；名单初始化后固定 |
| `init` | `time` | integer | 否 | 初始模拟毫秒基点，非负，默认 `0`；一般省略 |
| `init` | `election_timeout_min_ms` | integer | 否 | 随机选举超时下限，默认 `100`，至少 `100` |
| `init` | `election_timeout_max_ms` | integer | 否 | 随机选举超时上限，默认 `500`，至多 `500` |
| `init` | `heartbeat_interval_ms` | integer | 否 | 心跳间隔，默认 `50`，至少 `1` |
| `advance` | `time` | integer | 是 | 兼容用的手动虚拟时间推进；不能倒退，每次最多推进 `60000` 毫秒。正常运行无需调用 |
| `set-online` | `authority` | string | 是 | 已注册的 AA 名称，区分大小写 |
| `set-online` | `online` | boolean | 是 | `false` 模拟故障，`true` 模拟恢复 |
| `status` | 无 | — | — | 只传 `{"action":"status"}`，读取当前状态；必要时先结算已到期事件 |

`action` 在所有请求中必填。初始化参数须满足 `1 <= heartbeat_interval_ms < election_timeout_min_ms < election_timeout_max_ms <= 500`。服务启动后由后台定时任务使用单调时钟自动处理到期选举和心跳；无需调用 `advance`。`advance` 保留用于兼容旧客户端和手动测试。响应的 `time` 是从初始化或手动推进基点累计的模拟毫秒数，不是 Unix 时间戳。服务重启后会在已保存的模拟时间上重新安排截止时间，不把停机时间计入心跳；当前只支持单 worker。名单与 `auth-setup` 的机构密钥记录独立，不要求先创建密钥，也不会自动创建密钥。不需要设置 `DACF_CA_*` 环境变量。

初始化请求：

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

初始化后等待一个选举超时，再读取状态；也可以短间隔轮询 `status`：

```json
{"action":"status"}
```

以下 `advance` 示例仅用于兼容和手动测试：

```json
{"action":"advance","time":112}
```

```json
{"action":"set-online","authority":"AA3","online":false}
```

```json
{"action":"status"}
```

`set-online` 使用上一次响应的 `CA` 名称即可模拟当前 CA 故障；恢复时将同一 AA 的 `online` 改为 `true`。发生故障后，后台定时任务会在其他节点的选举超时到达时自动触发重新选举。

### 接口输出

四种动作成功时均返回 `200 OK` 和同一结构的状态对象。以下是顶层字段：

| 字段 | JSON 类型 | 含义及作用 |
| --- | --- | --- |
| `mode` | string | 固定为 `simulation` |
| `time` | integer | 当前模拟毫秒时间；由后台单调时钟推进 |
| `CA` | string 或 null | 当前可用 CA 名称；尚未选出、故障待重选或失去多数派时为 `null` |
| `term` | integer | 当前各节点任期的最大值；可能与某个节点自身任期不同 |
| `quorum` | integer | 当选所需票数，`floor(AA 总数 / 2) + 1` |
| `quorum_available` | boolean | 在线节点数是否达到多数门槛；为 `true` 不代表已经选出 CA |
| `authorities` | string[] | 初始化时确定的 AA 名称列表，响应中按名称排序 |
| `election_timeout_min_ms` | integer | 当前选举超时下限 |
| `election_timeout_max_ms` | integer | 当前选举超时上限 |
| `heartbeat_interval_ms` | integer | 当前心跳间隔 |
| `nodes` | object | 以 AA 名称为键的节点状态映射 |
| `events` | object[] | 本次请求中处理的事件；`status` 恰好结算到期事件时也可能非空 |
| `recent_events` | object[] | 最近 60 条非心跳选举事件，带递增 `sequence`，持久化以供状态轮询展示 |
| `events_truncated` | boolean | 本次事件超过 256 条时为 `true`，仅保留最近 256 条 |
| `instance_initialized` | boolean | API-02 是否已首次成功执行 |
| `instance_creator_ca` | string 或 null | 首次实例化时的 CA；历史状态可能为 `null` |
| `gp_initialized` | boolean | `gp` 是否已经创建或从旧数据库恢复 |
| `gp_creator_ca` | string 或 null | 首次创建 `gp` 时的 CA；历史状态可能为 `null` |
| `initialized_authorities` | string[] | 已完成 API-04 初始化的机构名称 |

`nodes.<AA 名称>` 的结构：

| 字段 | JSON 类型 | 含义 |
| --- | --- | --- |
| `role` | string | `AA`、`candidate` 或 `CA` |
| `term` | integer | 该节点当前任期 |
| `voted_for` | string 或 null | 本任期投给的 AA；未投票为 `null` |
| `votes` | string[] | 该节点作为候选者或 CA 时收到的投票者名称 |
| `online` | boolean | 是否参与模拟选举和心跳 |
| `election_deadline` | integer | 该节点下一次选举超时的模拟毫秒时间；CA 状态时不用于触发选举 |
| `heartbeat_due` | integer 或 null | CA 下次心跳的模拟毫秒时间；非 CA 为 `null` |

`events` 中每项都有整数 `time` 和字符串 `type`。`candidate`、`elected`、`heartbeat`、`step_down` 带 `authority`；`vote` 带 `voter` 和 `candidate`；`online`、`offline` 带 `authority`。涉及选举任期的事件还带 `term`；`elected` 额外带 `votes` 投票者列表。`events` 只描述本次请求，`recent_events` 保存最近 60 条非心跳事件供页面展示，不等同完整审计日志。

初始化后的响应示例（随机截止时间仅作示意）：

```json
{
  "mode": "simulation",
  "time": 0,
  "CA": null,
  "term": 0,
  "quorum": 2,
  "quorum_available": true,
  "authorities": ["AA1", "AA2", "AA3"],
  "election_timeout_min_ms": 100,
  "election_timeout_max_ms": 500,
  "heartbeat_interval_ms": 50,
  "nodes": {
    "AA1": {"role":"AA","term":0,"voted_for":null,"votes":[],"online":true,"election_deadline":427,"heartbeat_due":null},
    "AA2": {"role":"AA","term":0,"voted_for":null,"votes":[],"online":true,"election_deadline":157,"heartbeat_due":null},
    "AA3": {"role":"AA","term":0,"voted_for":null,"votes":[],"online":true,"election_deadline":112,"heartbeat_due":null}
  },
  "events": [],
  "recent_events": [],
  "events_truncated": false,
  "instance_initialized": false,
  "gp_initialized": false,
  "instance_creator_ca": null,
  "gp_creator_ca": null,
  "initialized_authorities": []
}
```

达到首次随机选举超时后的响应示例（为展示结构使用固定随机源，正式接口的 CA 与截止时间不固定）：

```json
{
  "mode": "simulation",
  "time": 112,
  "CA": "AA3",
  "term": 1,
  "quorum": 2,
  "quorum_available": true,
  "authorities": ["AA1", "AA2", "AA3"],
  "election_timeout_min_ms": 100,
  "election_timeout_max_ms": 500,
  "heartbeat_interval_ms": 50,
  "nodes": {
    "AA1": {"role":"AA","term":1,"voted_for":"AA3","votes":[],"online":true,"election_deadline":326,"heartbeat_due":null},
    "AA2": {"role":"AA","term":1,"voted_for":"AA3","votes":[],"online":true,"election_deadline":283,"heartbeat_due":null},
    "AA3": {"role":"CA","term":1,"voted_for":"AA3","votes":["AA3","AA1","AA2"],"online":true,"election_deadline":591,"heartbeat_due":162}
  },
  "events": [
    {"time":112,"type":"candidate","authority":"AA3","term":1},
    {"time":112,"type":"vote","voter":"AA1","candidate":"AA3","term":1},
    {"time":112,"type":"vote","voter":"AA2","candidate":"AA3","term":1},
    {"time":112,"type":"elected","authority":"AA3","term":1,"votes":["AA3","AA1","AA2"]},
    {"time":112,"type":"heartbeat","authority":"AA3","term":1}
  ],
  "recent_events": [
    {"time":112,"type":"candidate","authority":"AA3","term":1,"sequence":1},
    {"time":112,"type":"vote","voter":"AA1","candidate":"AA3","term":1,"sequence":2},
    {"time":112,"type":"vote","voter":"AA2","candidate":"AA3","term":1,"sequence":3},
    {"time":112,"type":"elected","authority":"AA3","term":1,"votes":["AA3","AA1","AA2"],"sequence":4}
  ],
  "events_truncated": false,
  "instance_initialized": false,
  "gp_initialized": false,
  "instance_creator_ca": null,
  "gp_creator_ca": null,
  "initialized_authorities": []
}
```

将 AA3 设为离线时，本次响应中 `CA=null`、`term=1`、`quorum_available=true`，AA3 的 `online=false`，`events` 为 `[ {"time":112,"type":"offline","authority":"AA3"} ]`。此时虽有多数 AA 在线，仍需等到其随机选举超时；后台定时任务会自动重选。`status` 返回同一结构。

**错误状态码与前端处理：**

| HTTP 状态码 | 原因 | 前端处理 |
| --- | --- | --- |
| 409 Conflict | 非 `init` 操作前尚未初始化；或重复调用 `init` | 先初始化一次；已有状态可用 `status` 查询，不能重复初始化改名单 |
| 413 Payload Too Large | 请求体超过服务限制 | 缩减请求体，核对 AA 名单大小 |
| 422 Unprocessable Entity | 非法 JSON、动作或字段错误、手动时间倒退或超出步长、AA 不存在、超时参数不合法 | 按输入表修正；手动推进时从最近返回的 `time` 继续 |
| 404 Not Found | 请求路径错误 | 核对路径和代理转发 |
| 405 Method Not Allowed | 请求方法不是 POST | 改用 POST |
| 500 Internal Server Error | 数据库存储等内部异常 | 提示服务故障并联系后端；先查询状态再决定是否重试变更请求 |

例如重复初始化返回：

```json
{"error":{"code":"HTTP_409","message":"CA simulation is already initialized; the roster is fixed.","details":[]}}
```

### 选举状态与系统参数边界

状态写入原数据库的 `meta.ca_simulation`，保存每个节点的任期、投票、角色、在线标志和截止时间；服务重启后从原模拟时间恢复并重新安排计时，不补演停机期间的心跳。后台任务与 HTTP 操作共用服务锁，并在数据库事务中保存状态。服务只允许一个 worker 使用同一状态目录。旧轮值版本的 `ca_config`、`ca_initial` 不再用于选举，升级后首次调用 `init` 建立模拟状态。

这是单服务内的选举状态机模拟：逻辑节点之间的消息即时送达，没有独立 AA 服务、真实网络故障检测、分区或 Raft 日志复制。随机超时可能碰撞，分票时通过后续任期重试。低任期请求被拒绝，节点在自己的下次超时后再递增任期并自投。

新数据库启动时不创建 `gp`。必须先选出可用 CA，再调用 API-02，然后由当前 CA 状态下的 API-03 首次生成并保存 `gp`；后续 API-03 仅返回已保存值，换届不重新生成。已有数据库的 `gp` 原样恢复，不能追溯为某个 CA 生成。服务记录首次操作时的 CA 名称，但接口没有调用者身份认证，只能模拟 CA 执行，不能证明请求确实来自独立 CA 节点。选举本身不改变原服务集中管理机构主私钥的方式。

测试及可运行请求范例见 [Genca 验证记录](development/Genca验证记录.md)。

## 接口二：实例化（API-02）

### 接口作用

查看当前服务的曲线和序列化配置，对应 `PairingGroup("MNT224")` 和 `DACF(groupObj, verbose=False)`。

新状态库先选举 CA，再调用本接口创建 DACF 算法实例；已实例化时仅返回相同环境信息。此接口不会创建全局参数或清空密钥、密文，只返回 `curve`、`verbose`、`serialization`。

在新状态库中，本接口是 API-03 的必需前置步骤；选举前调用返回 `409`。已有 `gp` 的历史状态可直接恢复实例。

### 请求方式与路径

```http
POST /v1/algorithm/instance
```

完整请求地址：`BASE_URL/v1/algorithm/instance`。


### 调用方/权限

通常由部署方或可信业务后台调用。

### 接口输入

无

### 接口输出

成功状态码：`200 OK`。

| 字段 | JSON 类型 | 含义 | 后续用途 |
| --- | --- | --- | --- |
| `curve` | string | 当前曲线参数名称，固定 MNT224 | 供算法对接方核对运行环境 |
| `verbose` | boolean | 当前调试开关，固定 false | 状态说明 |
| `serialization` | string | 返回数据的编码格式版本，固定 `dacf-json-v1` | 供对接方识别数据格式 |


```json
{
  "curve":"MNT224",
  "verbose":false,
  "serialization":"dacf-json-v1"
}
```

正常重启且使用同一数据目录时，全局参数保持不变。

**错误状态码与前端处理：**

| HTTP 状态码                  | 原因                                             | 前端处理                              |
| ------------------------- | ---------------------------------------------- | --------------------------------- |
| 409 Conflict              | 新状态库尚未选出可用 CA                         | 先用 Genca 选举 CA，再调用本接口       |
| 413 Payload Too Large     | Content-Length 声明值或实际读取的请求体超过服务限制（含分块传输）       | 移除请求体                             |
| 422 Unprocessable Entity  | 存在非空请求体，包括 `{}`、`null`、空白字符、非法 JSON 或分块传输的非空内容 | 省略 body / data / json 参数，发送零字节请求体 |
| 404 Not Found             | 请求路径错误或使用已关闭的旧路由                               | 核对 BASE_URL、路径及代理转发配置             |
| 405 Method Not Allowed    | 请求方法不是 POST                                    | 改用 POST                           |
| 500 Internal Server Error | 服务内部异常                                         | 提示服务故障并联系后端；此读取请求可重试              |

## 接口三：全局参数初始化（API-03）

### 接口作用

中央授权方生成全局公共参数 `gp`，供机构初始化、用户密钥生成、加密和解密共用，对应原算法的 `scheme.GlobalSetup()`。

这里需要区分两种调用方式：原始 Python 函数每次调用都会重新随机生成参数；**本 HTTP 接口只在新状态库首次成功调用时生成并保存参数，后续重复调用返回同一套参数**。首次调用前必须已经选出 CA 并执行 API-02；当前 CA 不可用时首次调用返回 `409`。

### 请求方式与路径

```http
POST /v1/algorithm/global-setup
```


### 调用方/权限

通常由中央授权管理后台调用。首次成功调用由当前模拟 CA 执行；本服务不验证调用者身份。已保存参数时仅读取，不替换。

### 接口输入

无

### 接口输出

成功状态码：`200 OK`。

| 字段 | JSON 类型 | 原算法类型 | 含义及作用 |
| --- | --- | --- | --- |
| `gp` | object | dict | 全局公共参数集合 |
| `gp.g1` | object | G1 群元素 | 公共群元素，用于后续群运算 |
| `gp.g2` | object | G2 群元素 | 公共群元素，用于后续群运算 |
| `gp.egg` | object | GT 群元素 | 配对结果公共参数 |
| `gp.H` | object | callable | 将用户身份映射到 G2 的函数描述 |
| `gp.F` | object | callable | 将完整属性映射到 G2 的函数描述 |

```json
{
  "gp":{
    "g1":{"group":"G1","encoding":"charm-base64","value":"<base64>"},
    "g2":{"group":"G2","encoding":"charm-base64","value":"<base64>"},
    "egg":{"group":"GT","encoding":"charm-base64","value":"<base64>"},
    "H":{"kind":"hash-to-group","target":"G2","implementation":"Charm PairingGroup.hash"},
    "F":{"kind":"hash-to-group","target":"G2","implementation":"Charm PairingGroup.hash"}
  }
}
```

**如何理解群元素的 JSON 表示：**

| 子字段 | 类型 | 含义 |
| --- | --- | --- |
| `group` | string | 元素所属类型：G1、G2、GT，或后续主私钥中的标量域 ZR |
| `encoding` | string | 固定为 `charm-base64` |
| `value` | string | 先执行 Charm 的 `group.serialize(element)`，再将得到的字节进行标准 Base64 编码 |


**错误状态码与前端处理：**

| HTTP 状态码                  | 原因                                             | 前端处理                              |
| ------------------------- | ---------------------------------------------- | --------------------------------- |
| 409 Conflict              | 首次生成 `gp` 前尚未选举 CA、未实例化，或当前 CA 不可用 | 先选举 CA 并执行 API-02，再重试       |
| 413 Payload Too Large     | Content-Length 声明值或实际读取的请求体超过服务限制（含分块传输）       | 移除请求体                             |
| 422 Unprocessable Entity  | 存在非空请求体，包括 `{}`、`null`、空白字符、非法 JSON 或分块传输的非空内容 | 省略 body / data / json 参数，发送零字节请求体 |
| 404 Not Found             | 请求路径错误或使用已关闭的旧路由                               | 核对 BASE_URL、路径及代理转发配置             |
| 405 Method Not Allowed    | 请求方法不是 POST                                    | 改用 POST                           |
| 500 Internal Server Error | 参数读取、群元素序列化等内部异常                               | 提示服务故障并联系后端；此读取请求可重试              |

## 接口四：属性权威初始化（API-04）

### 接口作用

为一个属性权威生成公钥 `pk` 和主私钥 `msk`，对应原算法的 `scheme.AuthSetup(gp, name)`。

例如创建权威 UT 后，该权威可以负责 `ROLE:STUDENT@UT`、`DEGREE:PHD@UT` 等多个属性名，不需要为每个属性另建一个权威。服务端保存 pk 和 msk，后续自动调用。

### 请求方式与路径

```http
POST /v1/algorithm/auth-setup
Content-Type: application/json
```

### 调用方/权限

业务上应由可信属性权威后台调用。新状态库需先完成 CA 选举、实例化和全局初始化；`name` 必须在 Genca 名单中且对应 AA 在线。各 AA 分别调用一次本接口，不能用单次调用替代全部机构初始化。服务不验证请求是否真的来自对应 AA 进程。

### 接口输入

| 参数     | JSON 类型 | 是否必填 | 来源/示例 | 含义及约束                                                                |
| ------ | ------- | ---- | ----- | -------------------------------------------------------------------- |
| `name` | string  | 是    | `UT`  | 非空且非全空白的权威机构名；为兼容策略，使用字母、数字、下划线、连字符或点号，不带首尾空白；与属性中的 @AUTH 完全一致，区分大小写 |

```json
{
  "name": "UT"
}
```

多个权威分别调用，例如 UT、ORG 各调用一次。相同 name 已存在时返回 409，不覆盖旧密钥。


### 接口输出

成功状态码：`201 Created`。

| 字段 | JSON 类型 | 原算法类型 | 含义及作用 |
| --- | --- | --- | --- |
| `pk` | object | dict | 权威公钥，用于加密 |
| `pk.name` | string | str | 权威名称 |
| `pk.egga` | object | GT 群元素 | 与该权威秘密标量 alpha 对应的公共参数 |
| `pk.gy` | object | G1 群元素 | 与该权威秘密标量 y 对应的公共参数 |
| `msk` | object | dict | 权威主私钥，用于签发用户属性私钥 |
| `msk.name` | string | str | 权威名称，与 pk.name 相同 |
| `msk.alpha` | object | ZR 标量 | 权威主秘密参数，必须保密 |
| `msk.y` | object | ZR 标量 | 权威主秘密参数，必须保密 |

```json
{
  "pk":{
    "name":"UT",
    "egga":{"group":"GT","encoding":"charm-base64","value":"<base64>"},
    "gy":{"group":"G1","encoding":"charm-base64","value":"<base64>"}
  },
  "msk":{
    "name":"UT",
    "alpha":{"group":"ZR","encoding":"charm-base64","value":"<base64>"},
    "y":{"group":"ZR","encoding":"charm-base64","value":"<base64>"}
  }
}
```


本接口不是密钥查询接口：重复调用返回 409，不重新返回旧 msk。后续接口由服务端读取已保存的主私钥，不要求调用方传入 `authMskChain`。

**<span style="color: red;">错误状态码与前端处理：</span>**

| <span style="color: red;">HTTP 状态码</span> | <span style="color: red;">原因</span> | <span style="color: red;">前端处理</span> |
| --- | --- | --- |
| <span style="color: red;">409 Conflict</span> | <span style="color: red;">尚未完成全局初始化，或相同 name 的权威已存在</span> | <span style="color: red;">先由 CA 创建 gp；已存在机构不能重复初始化，不会返回旧 msk</span> |
| <span style="color: red;">413 Payload Too Large</span> | <span style="color: red;">Content-Length 声明值或实际读取的请求体超过服务限制（含分块传输）</span> | <span style="color: red;">减少请求内容，只提交 name</span> |
| <span style="color: red;">422 Unprocessable Entity</span> | <span style="color: red;">非法 JSON、缺少或多余字段，name 非法，或不在选举名单/AA 离线</span> | <span style="color: red;">按输入表修正请求；先恢复离线 AA</span> |
| <span style="color: red;">404 Not Found</span> | <span style="color: red;">请求路径错误或使用已关闭的旧路由</span> | <span style="color: red;">核对 BASE_URL、路径及代理转发配置</span> |
| <span style="color: red;">405 Method Not Allowed</span> | <span style="color: red;">请求方法不是 POST</span> | <span style="color: red;">改用 POST</span> |
| <span style="color: red;">500 Internal Server Error</span> | <span style="color: red;">机构密钥生成、序列化或数据库写入等内部异常</span> | <span style="color: red;">联系后端确认机构状态，避免自动重复创建</span> |

## 接口五：用户属性密钥生成（API-05）

### 接口作用

根据用户身份和已核验的属性，生成用户属性私钥及聚合通行证，对应原算法的
`scheme.KeyGen(gp, gid, authMskChain, attributes, time)`。

服务端根据属性中的机构名称找到已持久化的机构主私钥，使用服务端保存的 gp 完成用户私钥签发。一个用户可以拥有一权威的多个属性及不同权威的属性。

### 请求方式与路径

```http
POST /v1/algorithm/keygen
Content-Type: application/json
```

### 调用方/权限

业务上应由可信注册/授权后台调用。后台先核验用户身份及属性，再签发私钥；服务自身不核验管理员身份或用户声明的业务属性。


### 接口输入

| 参数           | JSON 类型                   | 是否必填 | 来源/示例        | 含义及约束                                         |
| ------------ | ------------------------- | ---- | ------------ | --------------------------------------------- |
| `gid`        | string                    | 是    | `USER_001`   | 非空的用户唯一身份；区分大小写                               |
| `attributes` | string[]                  | 是    | 见下例          | 非空的完整属性数组；同一机构下同一属性名不可重复                      |
| `time`       | integer / number / string | 是    | `1700000000` | 本次属性私钥签发的时间戳；建议使用 Unix 秒级整数；不能为布尔值、空字符串或无限浮点数 |

完整属性格式为 `NAME:VALUE@AUTH`：NAME 是属性名，VALUE 是属性值，AUTH 是签发权威。

```json
{
  "gid": "USER_001",
  "attributes": [
    "ROLE:STUDENT@UT",
    "DEGREE:PHD@UT"
  ],
  "time": 1700000000
}
```

该请求表示：为用户 USER_001 签发 UT 权威下的“角色为学生”和“学位为博士”两个属性。

输入检查规则：

- 同一属性名、同一机构只能提交一次；不能同时提交 `ROLE:STUDENT@UT` 和 `ROLE:TEACHER@UT`，也不能重复提交同一项。
- 所有机构必须先调用接口四创建。缺少任一机构返回 422，不会只签发其中一部分。
- 每次成功仍返回 201，并生成新的随机私钥；
- `time` 会原样写入每个 `sks` 部分私钥；同一次 `KeyGen` 调用的所有属性共用同一个时间戳。
- `gp` 与机构主私钥集合 `authMskChain` 均由服务端加载，HTTP 不接收这两个字段。==如果觉得数据由服务端保存下来不合适，这个可以后续再改动。==


### 接口输出

成功状态码：`201 Created`。

外层字段：

| 字段         | JSON 类型 | 含义及后续用途                 |
| ---------- | ------- | ----------------------- |
| `user_key` | object  | 原算法返回的完整用户密钥对象，包含下面四个字段 |

`user_key` 的四个字段：

| 字段 | JSON 类型 | 原算法类型 | 含义及作用 |
| --- | --- | --- | --- |
| `gid` | string | str | 用户唯一身份 |
| `attr_names` | string[] | set | 属性名集合转为升序数组，如 `DEGREE@UT`、`ROLE@UT`，不包含属性值 |
| `sks` | object | dict | 部分属性私钥字典，键为属性名，例如 `sks["ROLE@UT"]` |
| `access_pass` | string | str | 将属性名与部分私钥哈希排序聚合，经 SM3 得到的十进制摘要字符串 |

`sks` 中每个部分私钥的字段：

| 字段 | JSON 类型 | 含义及作用 |
| --- | --- | --- |
| `gid` | string | 私钥所属用户 gid |
| `auth` | string | 签发机构名称，例如 UT |
| `attr_name` | string | 去掉值的属性名，例如 ROLE@UT |
| `K` | object，G2 | 绑定用户身份、机构和完整属性的私钥项，群元素结构见接口三 |
| `KP` | object，G1 | 与随机标量和时间戳哈希共同生成的 `t` 绑定的私钥项，同样使用 group/encoding/value 表示 |
| `PartialAttributeKeyHash` | string | 本部分属性私钥的 SM3 哈希，64 位小写十六进制 |
| `time` | integer / number / string | 本次签发时传入的原始时间戳；参与 `PartialAttributeKeyHash` 计算，修改后校验必然失败 |

实例：

```json
{
  "user_key":{
    "gid":"USER_001",
    "attr_names":["DEGREE@UT","ROLE@UT"],
    "sks":{
      "DEGREE@UT":{
        "gid":"USER_001","auth":"UT","attr_name":"DEGREE@UT",
        "K":{"group":"G2","encoding":"charm-base64","value":"<base64>"},
        "KP":{"group":"G1","encoding":"charm-base64","value":"<base64>"},
        "PartialAttributeKeyHash":"<64位SM3哈希>",
        "time":1700000000
      },
      "ROLE@UT":{
        "gid":"USER_001","auth":"UT","attr_name":"ROLE@UT",
        "K":{"group":"G2","encoding":"charm-base64","value":"<base64>"},
        "KP":{"group":"G1","encoding":"charm-base64","value":"<base64>"},
        "PartialAttributeKeyHash":"<64位SM3哈希>",
        "time":1700000000
      }
    },
    "access_pass":"<聚合摘要的十进制字符串>"
  }
}
```


要求 gid、access_pass 用于上链，attr_names、sks 不上链；本服务只返回结果，不自动发送区块链交易。

**<span style="color: red;">错误状态码与前端处理：</span>**

| <span style="color: red;">HTTP 状态码</span> | <span style="color: red;">原因</span> | <span style="color: red;">前端处理</span> |
| --- | --- | --- |
| <span style="color: red;">413 Payload Too Large</span> | <span style="color: red;">Content-Length 声明值或实际读取的请求体超过服务限制（含分块传输）</span> | <span style="color: red;">减少请求内容</span> |
| <span style="color: red;">422 Unprocessable Entity</span> | <span style="color: red;">非法 JSON、缺少或多余字段，gid/属性/时间戳非法、重复属性名，或权威未初始化</span> | <span style="color: red;">按输入表修正；先创建所需权威</span> |
| <span style="color: red;">404 Not Found</span> | <span style="color: red;">请求路径错误或使用已关闭的旧路由；不是用户未登记</span> | <span style="color: red;">核对 BASE_URL、路径及代理转发配置</span> |
| <span style="color: red;">405 Method Not Allowed</span> | <span style="color: red;">请求方法不是 POST</span> | <span style="color: red;">改用 POST</span> |
| <span style="color: red;">500 Internal Server Error</span> | <span style="color: red;">私钥生成或序列化等内部异常</span> | <span style="color: red;">联系后端；重试会重新生成私钥，不保证与前次相同</span> |

## 接口六：混合加密（API-06）

### 接口作用

将明文数据进行 SM4 加密，并使用属性策略对 SM4 密钥材料进行 DACF 加密；保存密文后返回完整混合密文结果，对应原算法的 `HybridEncrypt(...)`。

本接口统一支持文本、二进制、文件、图片、音频和视频。文件按原始字节加密，不解析或转码其内容。独立上传接口已关闭，文件也通过本接口的 JSON 请求提交。

### 请求方式与路径

```http
POST /v1/algorithm/hybrid-encrypt
Content-Type: application/json
```

只接收 JSON，不接收 multipart 表单或服务器文件路径。

### 调用方/权限

调用方提交数据拥有者标识 DO_id、策略和明文内容


### 接口输入

| 参数 | JSON 类型 | 是否必填 | 来源/示例 | 含义及约束 |
| --- | --- | --- | --- | --- |
| `DO_id` | string | 是 | 业务系统指定，例如 USER_001 | 非空数据拥有者标识；服务不验证调用者身份 |
| `policy_str` | string | 是 | `ROLE:STUDENT@UT` | 访问策略，叶子必须使用含属性值的完整属性 |
| `plaintext` | string | 与 data_base64 二选一 | `需要加密的中文文本` | 文本明文；允许空字符串 |
| `data_base64` | string | 与 plaintext 二选一 | `AP+A` | 原始二进制字节的标准 Base64；不含 data URL 前缀 |
| `filename` | string | 否 | `报告.pdf` | 只有传 data_base64 时可以填写；填写后按文件保存原名，解密时自动返回 |

输入选择规则：

| 要加密什么       | 传哪些字段                   | 解密后的类型       |
| ----------- | ----------------------- | ------------ |
| 普通文本        | plaintext               | text         |
| 没有文件名的字节数据  | data_base64，不传 filename | bytes        |
| 文档、图片、音频、视频 | data_base64 + filename  | file，并返回原文件名 |

plaintext 和 data_base64 必须且只能出现一个字段，且值必须为字符串；不用的字段直接省略，不要传 null。plaintext 不接受数字、布尔值、对象或数组；业务 JSON 应先自行序列化成字符串。字节数组直接做 Base64 编码，不需要先调用 UTF-8 encode。

容易混淆的表单值（假定 DO_id、policy_str 已正确填写）：

| 内容字段 | 是否可用 | 说明 |
| --- | --- | --- |
| `plaintext: ""` | 是 | 空文本，不能用 `if (!plaintext)` 误判为缺失 |
| `data_base64: ""` | 是 | 零字节二进制；附 filename 时是零字节文件 |
| 两项均省略或均为 null | 否，422 | 没有选择明文输入 |
| 两项都是字符串，包括两个空字符串 | 否，422 | 同时选择了两种输入 |
| plaintext 非 null，data_base64 为 null | 否，422 | 两个字段同时出现；必须省略不用的字段 |
| filename 非 null，却没有 data_base64 | 否，422 | 文件名只能搭配二进制内容 |
| `plaintext: [0,255]` | 否，422 | 数组不是 bytes；先转 Uint8Array，再编码成 Base64 |

策略支持小写 `and`、`or` 和括号；所有涉及的机构须已创建。

| 需求 | `policy_str` 示例 | 满足条件 |
| --- | --- | --- |
| 同时满足两个属性 | `(ROLE:STUDENT@UT and DEGREE:PHD@UT)` | 学生且博士 |
| 任意满足一个属性 | `(ROLE:STUDENT@UT or DEGREE:PHD@UT)` | 学生或博士 |
| 同一属性的多个可选值 | `(ROLE:STUDENT@UT or ROLE:TEACHER@UT)` | 学生或教师 |
| AND/OR 组合 | `((ROLE:STUDENT@UT or ROLE:TEACHER@UT) and DEGREE:PHD@UT)` | 学生或教师，同时是博士 |

混合使用 `and/or` 时用括号明确分组，不依赖运算符的默认优先级。策略中的同一属性名可在不同分支使用不同值；单个用户私钥仍只保存每个属性名的一项取值。



数据默认上限为 10 MiB：文本按 UTF-8 编码后的字节数计算，Base64 按解码后的字节数计算。允许零字节文件。文件名必须是单个非空名称，不允许 `.`、`..`、`/`、`\`、`:` 及 ASCII 控制字符；不能传 `C:\文件.pdf` 或 `/tmp/文件.pdf`。


文本请求示例：

```json
{
  "DO_id": "USER_001",
  "policy_str": "ROLE:STUDENT@UT",
  "plaintext": "需要加密的中文文本"
}
```

文件请求示例：

```json
{
  "DO_id": "USER_001",
  "policy_str": "ROLE:STUDENT@UT",
  "data_base64": "AP+A",
  "filename": "示例.bin"
}
```

`AP+A` 是三个字节 `00 FF 80` 的真实 Base64 示例。PDF、图片、音频和视频请替换为对应完整文件字节的 Base64，并使用实际文件名。路径字符串作为 plaintext 提交时只会加密路径文字，不会读取该路径的文件。

gp 从持久化状态加载，groupObj、scheme 在服务端构造，pks 从已建机构加载。HTTP 不接收完整公钥链、数据库连接或服务器路径；db_path 不开放为请求字段（==默认存储在服务器本地sqlite数据库==）。

### 接口输出

成功状态码：`201 Created`。

外层输出字段：

| 字段          | JSON 类型 | 含义及后续用途             |
| ----------- | ------- | ------------------- |
| `hybrid_ct` | object  | 原算法对应的六项混合密文结果，字段如下 |

`hybrid_ct` 的六个字段：

| 字段 | JSON 类型 | 含义及作用 |
| --- | --- | --- |
| `DO_id` | string | 数据拥有者 gid |
| `data_ct` | object | SM4 数据密文，包含数据编号、IV 和封装密文 |
| `key_ct` | object | DACF 密钥密文，不是私钥，也不是明文 SM4 密钥 |
| `key_ct_hash` | string | key_ct 的 SHA-256 哈希，64 位小写十六进制；与 key_ct 并列，不放入 key_ct 内部 |
| `data_ct_addr` | string | `db://sm4_ciphertexts/<正整数编号>`，本服务状态库中的 SM4 密文地址 |
| `data_ct_hash` | string | 对 IV 原始字节与 ciphertext 原始字节拼接后求 SHA-256，64 位小写十六进制 |

`data_ct` 子字段：

| 字段           | HTTP 类型       | 原算法类型       | 含义及作用                                            |
| ------------ | ------------- | ----------- | ------------------------------------------------ |
| `data_id`    | string        | str         | 本次 SM4 数据编号，32 位小写十六进制                           |
| `iv`         | string，Base64 | bytes，16 字节 | SM4-CBC 初始化向量，用于引入随机性并参与正确解密；不是秘密密钥              |
| `ciphertext` | string，Base64 | bytes       | 包含格式头、SM4 加密内容和 HMAC-SHA256 校验标签的完整封装，不能只保留其中一部分 |

`key_ct` 子字段：

| 字段 | HTTP 类型 | 原算法类型 | 含义及作用 |
| --- | --- | --- | --- |
| `policy_name` | string | str | 从 policy_str 去掉属性值后的策略，如 ROLE@UT；不是输入策略的替代品 |
| `C0` | object | GT | 保存经过掩蔽的对称密钥材料 |
| `C1` | object，叶子标识到群元素的字典 | dict，值为 GT | 绑定秘密份额与机构公钥 |
| `C2` | object，叶子标识到群元素的字典 | dict，值为 G1 | 配合用户私钥消去随机掩蔽项 |
| `C3` | object，叶子标识到群元素的字典 | dict，值为 G1 | 配合用户标识与零秘密份额完成解密 |
| `C4` | object，叶子标识到群元素的字典 | dict，值为 G2 | 绑定完整属性，包括属性值 |


实例：

```json
{
  "hybrid_ct":{
    "DO_id":"USER_001",
    "data_ct":{
      "data_id":"<32位SM4数据编号>",
      "iv":"<16字节IV的Base64>",
      "ciphertext":"<封装密文的Base64>"
    },
    "key_ct":{
      "policy_name":"ROLE@UT",
      "C0":{"group":"GT","encoding":"charm-base64","value":"<base64>"},
      "C1":{"ROLE@UT":{"group":"GT","encoding":"charm-base64","value":"<base64>"}},
      "C2":{"ROLE@UT":{"group":"G1","encoding":"charm-base64","value":"<base64>"}},
      "C3":{"ROLE@UT":{"group":"G1","encoding":"charm-base64","value":"<base64>"}},
      "C4":{"ROLE@UT":{"group":"G2","encoding":"charm-base64","value":"<base64>"}}
    },
    "key_ct_hash":"<64位SHA-256哈希>",
    "data_ct_addr":"db://sm4_ciphertexts/1",
    "data_ct_hash":"<64位SHA-256哈希>"
  }
}
```


本接口不自动上链。根据当前参数说明，上链内容为 DO_id、key_ct、key_ct_hash、data_ct_addr、data_ct_hash；SM4 数据密文 data_ct 留在链下数据库。链上读取方取出后四项即可调用接口七，DO_id 仅用于业务归属。user_key、机构主私钥及明文不上链。


**<span style="color: red;">错误状态码与前端处理：</span>**

| <span style="color: red;">HTTP 状态码</span> | <span style="color: red;">原因</span> | <span style="color: red;">前端处理</span> |
| --- | --- | --- |
| <span style="color: red;">403 Forbidden</span> | <span style="color: red;">底层加密算法抛出访问拒绝异常；不是令牌验证失败</span> | <span style="color: red;">核对策略和算法配置，联系后端</span> |
| <span style="color: red;">409 Conflict</span> | <span style="color: red;">底层加密算法抛出完整性异常；不是拥有者 gid 重复</span> | <span style="color: red;">核对算法输入和服务状态，联系后端</span> |
| <span style="color: red;">413 Payload Too Large</span> | <span style="color: red;">UTF-8 文本或 Base64 解码数据超过明文上限，或请求体声明值 / 实际字节数超过阈值（含分块传输）</span> | <span style="color: red;">缩小数据，并核对服务及反向代理的大小限制</span> |
| <span style="color: red;">422 Unprocessable Entity</span> | <span style="color: red;">非法 JSON、缺少或多余字段、明文选择错误、Base64/文件名/策略非法或权威未初始化</span> | <span style="color: red;">按输入表修正；先创建策略涉及的权威</span> |
| <span style="color: red;">404 Not Found</span> | <span style="color: red;">请求路径错误或使用已关闭的旧上传路由</span> | <span style="color: red;">使用本接口的 JSON 请求提交数据</span> |
| <span style="color: red;">405 Method Not Allowed</span> | <span style="color: red;">请求方法不是 POST</span> | <span style="color: red;">改用 POST</span> |
| <span style="color: red;">500 Internal Server Error</span> | <span style="color: red;">算法、临时文件、序列化或密文存储等内部异常</span> | <span style="color: red;">联系后端确认是否已写入密文，避免自动重复加密</span> |

## 接口七：混合解密（API-07）

### 接口作用

使用用户自己保存的完整私钥和从链上取得的密文元数据，恢复原始文本、字节数据或文件，对应 `HybridDecrypt(...)`。用户不限于数据拥有者；完整属性满足策略的其他用户也能解密。

服务验证输入结构及群元素、用户私钥的 SM3 哈希和聚合摘要、key_ct_hash；随后根据 data_ct_addr 读取链下 SM4 密文，核对 data_ct_hash，再执行 DACF 解密、SM4 认证及明文恢复。失败不返回部分明文。

### 请求方式与路径

```http
POST /v1/algorithm/hybrid-decrypt
Content-Type: application/json
```

### 调用方/权限

调用方提交自己的 user_key。属性名相同但属性值错误仍不能解密。OR 策略会尝试可用分支，并通过 SM4 认证标签确认正确密钥；全部不满足返回 403。

区块链查询由前端或业务后台完成，本接口不会查询合约、验证交易来源或读取链上最新 access_pass。

### 接口输入

顶层只接收下面两个必填对象：

| 参数          | JSON 类型 | 是否必填 | 来源/示例                    | 含义及约束                                            |
| ----------- | ------- | ---- | ------------------------ | ------------------------------------------------ |
| `user_key`  | object  | 是    | 用户保存的接口五、八或九响应.user_key  | 完整解密私钥，不是私钥编号、字符串或 access_pass 单值                |
| `hybrid_ct` | object  | 是    | 查询链上密文后提取下面四项；也可从接口六响应提取 | 只包含 key_ct、key_ct_hash、data_ct_addr、data_ct_hash |

`user_key` 的必填子字段：

| 字段 | JSON 类型 | 来源及约束 |
| --- | --- | --- |
| `gid` | string | 解密用户标识，非空；所有部分私钥 gid 必须与其一致 |
| `attr_names` | string[] | 非空且无重复的属性名数组，例如 ROLE@UT；与 sks 字典键完全一致 |
| `sks` | object | 完整部分属性私钥字典，原样保存接口五、八或九的输出 |
| `access_pass` | string | SM3 聚合摘要，1～78 位十进制数字字符串；不能转为 JavaScript Number |

`sks[属性名]` 的必填子字段：

| 字段                        | JSON 类型                   | 来源及约束                              |
| ------------------------- | ------------------------- | ---------------------------------- |
| `gid`                     | string                    | 等于 user_key.gid                    |
| `auth`                    | string                    | 等于字典键 @ 后的机构名                      |
| `attr_name`               | string                    | 等于当前 sks 字典键                       |
| `K`                       | object，G2                 | group/encoding/value 三项群元素对象，原样保存  |
| `KP`                      | object，G1                 | group/encoding/value 三项群元素对象，原样保存  |
| `PartialAttributeKeyHash` | string                    | 64 位小写十六进制 SM3 哈希                  |
| `time`                    | integer / number / string | 原签发时间值，不能改类型或数值；不能是布尔值、非有限数字或空白字符串 |

`hybrid_ct` 的四个必填子字段：

| 字段             | JSON 类型 | 来源及约束                                              |
| -------------- | ------- | -------------------------------------------------- |
| `key_ct`       | object  | 链上完整 DACF 密钥密文；子字段见下表                              |
| `key_ct_hash`  | string  | 链上 key_ct 的 SHA-256 哈希，64 位小写十六进制                  |
| `data_ct_addr` | string  | 链上 SM4 密文地址，例如 db://sm4_ciphertexts/1；指向当前服务配置的状态库 |
| `data_ct_hash` | string  | 链上 IV 与 SM4 封装密文原始字节的 SHA-256 哈希，64 位小写十六进制        |

`key_ct` 的必填子字段：

| 字段 | JSON 类型 | 来源及约束 |
| --- | --- | --- |
| `policy_name` | string | 去掉属性值的策略，支持 and、or、括号；原样保存 |
| `C0` | object，GT | 完整群元素对象 |
| `C1` | object，值为 GT | 字典键必须恰好覆盖策略叶子标识 |
| `C2` | object，值为 G1 | 同上，重复叶子的索引后缀须保留 |
| `C3` | object，值为 G1 | 同上 |
| `C4` | object，值为 G2 | 同上 |

群元素均为 `{ "group": "G1/G2/GT", "encoding": "charm-base64", "value": "实际Base64" }` 对象。服务严格校验类型、编码及群元素，不接受内部存储标记或 Python 对象。前端只需原样交接，不自行反序列化、计算哈希或重建叶子索引。

以下为完整结构示例；其中哈希、群元素和 access_pass 占位符须替换为实际输出，不可直接发送：

```json
{
  "user_key": {
    "gid": "USER_001",
    "attr_names": [
      "DEGREE@UT",
      "ROLE@UT"
    ],
    "sks": {
      "DEGREE@UT": {
        "gid": "USER_001",
        "auth": "UT",
        "attr_name": "DEGREE@UT",
        "K": {
          "group": "G2",
          "encoding": "charm-base64",
          "value": "<base64>"
        },
        "KP": {
          "group": "G1",
          "encoding": "charm-base64",
          "value": "<base64>"
        },
        "PartialAttributeKeyHash": "<64位SM3哈希>",
        "time": 1700000000
      },
      "ROLE@UT": {
        "gid": "USER_001",
        "auth": "UT",
        "attr_name": "ROLE@UT",
        "K": {
          "group": "G2",
          "encoding": "charm-base64",
          "value": "<base64>"
        },
        "KP": {
          "group": "G1",
          "encoding": "charm-base64",
          "value": "<base64>"
        },
        "PartialAttributeKeyHash": "<64位SM3哈希>",
        "time": 1700000000
      }
    },
    "access_pass": "<聚合摘要的十进制字符串>"
  },
  "hybrid_ct": {
    "key_ct": {
      "policy_name": "ROLE@UT",
      "C0": {
        "group": "GT",
        "encoding": "charm-base64",
        "value": "<base64>"
      },
      "C1": {
        "ROLE@UT": {
          "group": "GT",
          "encoding": "charm-base64",
          "value": "<base64>"
        }
      },
      "C2": {
        "ROLE@UT": {
          "group": "G1",
          "encoding": "charm-base64",
          "value": "<base64>"
        }
      },
      "C3": {
        "ROLE@UT": {
          "group": "G1",
          "encoding": "charm-base64",
          "value": "<base64>"
        }
      },
      "C4": {
        "ROLE@UT": {
          "group": "G2",
          "encoding": "charm-base64",
          "value": "<base64>"
        }
      }
    },
    "key_ct_hash": "<64位SHA-256哈希>",
    "data_ct_addr": "db://sm4_ciphertexts/1",
    "data_ct_hash": "<64位SHA-256哈希>"
  }
}
```

HTTP 输入不包含 DO_id、data_ct、user_key_id、ciphertext_id、gp、pks、db_path 或 output_dir；传入多余字段返回 422。不要把接口六的六项 hybrid_ct 整体直接回传，请提取四项。gp、群对象、算法实例、数据库路径和临时输出目录由服务端提供。



### 接口输出

成功状态码：`200 OK`。

| 字段 | JSON 类型 | 何时返回 | 含义及恢复方式 |
| --- | --- | --- | --- |
| `type` | string | 始终返回 | 明文类型，只能是 text、bytes 或 file |
| `plaintext` | string | type=text | 原始文本，可直接显示或使用，不再做 Base64 解码 |
| `data_base64` | string | type=bytes/file | 原始字节的标准 Base64；客户端解码后得到字节数组 |
| `filename` | string | type=file | 加密时传入的原文件名；客户端可按该名称保存文件 |

不适用的字段直接省略，不返回 null。

文本解密示例：

```json
{"type":"text","plaintext":"需要加密的中文文本"}
```

无文件名二进制解密示例：

```json
{"type":"bytes","data_base64":"AP+A"}
```

文件解密示例：

```json
{"type":"file","data_base64":"AP+A","filename":"示例.bin"}
```

文件解密后，服务端临时恢复并读取文件，然后清理临时文件。响应返回原始文件字节和文件名，不返回服务器路径。


**<span style="color: red;">错误状态码与前端处理：</span>**

| <span style="color: red;">HTTP 状态码</span> | <span style="color: red;">原因</span> | <span style="color: red;">前端处理</span> |
| --- | --- | --- |
| <span style="color: red;">403 Forbidden</span> | <span style="color: red;">用户属性不足、属性值不匹配，或 SM4 认证失败；不是令牌验证失败</span> | <span style="color: red;">提示无法解密，核对用户私钥及策略；不引导重新登录获取令牌</span> |
| <span style="color: red;">404 Not Found</span> | <span style="color: red;">SM4 密文表或指定记录不存在；请求路径错误也会返回路由 404</span> | <span style="color: red;">先核对 URL；路径正确时检查密文地址及服务使用的数据目录</span> |
| <span style="color: red;">409 Conflict</span> | <span style="color: red;">用户私钥的部分哈希/聚合摘要、key_ct_hash 或 data_ct_hash 校验不一致</span> | <span style="color: red;">重新取得可信私钥或密文元数据；不要自行改哈希绕过校验</span> |
| <span style="color: red;">413 Payload Too Large</span> | <span style="color: red;">Content-Length 声明值或实际读取的请求体超过服务限制（含分块传输）</span> | <span style="color: red;">只提交完整 user_key 和密文四项，不附带 data_ct</span> |
| <span style="color: red;">422 Unprocessable Entity</span> | <span style="color: red;">非法 JSON、缺少或多余字段、嵌套结构/群元素/哈希格式/策略/地址非法，或地址编号超范围</span> | <span style="color: red;">按输入表修正，原样使用真实响应值</span> |
| <span style="color: red;">405 Method Not Allowed</span> | <span style="color: red;">请求方法不是 POST</span> | <span style="color: red;">改用 POST</span> |
| <span style="color: red;">500 Internal Server Error</span> | <span style="color: red;">数据库读取、临时文件或其他内部异常</span> | <span style="color: red;">提示服务故障并联系后端；此解密请求可重试</span> |


## 接口八：用户密钥更新（API-08）

### 接口作用

根据提交的 gid 和完整属性集合重新生成用户私钥。服务端调用 `DACF.KeyUpdate(gp, gid, authMskChain, attributes, time)`，使用请求中的 `time` 重新计算每个属性的 `t`、`K`、`KP`、部分属性哈希和 `access_pass`。

`gp` 和 `authMskChain` 均由服务端加载。`attributes` 是更新后的完整属性集合。每次更新都重新生成随机密钥；相同时间戳的重复调用也非幂等，服务不要求时间戳晚于上次。

用户须将自己保存的 user_key 替换为本次返回的新对象，后续解密提交新对象。历史密文不会修改；新私钥仍满足原策略时可以继续解密。


### 请求方式与路径

```http
POST /v1/algorithm/key-update
Content-Type: application/json
```

### 调用方/权限

业务上应由可信密钥管理后台调用，并重新核验 `gid` 与 `attributes` 的授权关系。

### 接口输入

| 参数           | JSON 类型                   | 是否必填 | 来源/示例                                   | 含义及约束                             |
| ------------ | ------------------------- | ---- | --------------------------------------- | --------------------------------- |
| `gid`        | string                    | 是    | API-05 的 `响应.user_key.gid`，如 `USER_001` | 非空的用户身份标识，区分大小写；                  |
| `attributes` | string[]                  | 是    | `["ROLE:STUDENT@UT"]`                   | 重新签发后的非空完整属性集合；                   |
| `time`       | integer / number / string | 是    | Unix 秒级整数，如 `1900000000`                | 本次签发时间戳；不能为布尔值、空字符串或非有限浮点数；无需晚于上次 |

属性格式为 `NAME:VALUE@AUTH`，格式和长度限制见接口五。所有属性权威必须已初始化；同一权威下同一属性名只能出现一次。`authMskChain` 由服务端加载，无需提交。

```json
{
  "gid": "USER_001",
  "attributes": [
    "ROLE:STUDENT@UT",
    "DEGREE:PHD@UT"
  ],
  "time": 1800000000
}
```

### 接口输出

成功状态码：`200 OK`。

| 字段            | JSON 类型 | 含义及后续用途                                                             |
| ------------- | ------- | ------------------------------------------------------------------- |
| `user_key`    | object  | 本次重新签发的完整私钥，结构与 API-05 相同；包含 `gid`、`attr_names`、`sks`、`access_pass` |
| `updated`     | boolean | 成功时固定为 `true`，表示重新签发已完成                                             |

每个 `user_key.sks[*].time` 等于请求中的 `time`；群元素按 `group/encoding/value` 返回。`access_pass` 按字符串保存，不能转为 JavaScript Number。

实例：

```json
{
  "user_key": {
    "gid": "USER_001",
    "attr_names": [
      "DEGREE@UT",
      "ROLE@UT"
    ],
    "sks": {
      "DEGREE@UT": {
        "gid": "USER_001",
        "auth": "UT",
        "attr_name": "DEGREE@UT",
        "K": {
          "group": "G2",
          "encoding": "charm-base64",
          "value": "<base64>"
        },
        "KP": {
          "group": "G1",
          "encoding": "charm-base64",
          "value": "<base64>"
        },
        "PartialAttributeKeyHash": "<64位SM3哈希>",
        "time": 1800000000
      },
      "ROLE@UT": {
        "gid": "USER_001",
        "auth": "UT",
        "attr_name": "ROLE@UT",
        "K": {
          "group": "G2",
          "encoding": "charm-base64",
          "value": "<base64>"
        },
        "KP": {
          "group": "G1",
          "encoding": "charm-base64",
          "value": "<base64>"
        },
        "PartialAttributeKeyHash": "<64位SM3哈希>",
        "time": 1800000000
      }
    },
    "access_pass": "<聚合摘要的十进制字符串>"
  },
  "updated": true
}
```

### 常见错误

| <span style="color: red;">HTTP 状态码</span> | <span style="color: red;">原因</span> | <span style="color: red;">前端处理</span> |
| --- | --- | --- |
| <span style="color: red;">413 Payload Too Large</span> | <span style="color: red;">Content-Length 声明值或实际读取的请求体超过服务限制（含分块传输）</span> | <span style="color: red;">减少请求内容</span> |
| <span style="color: red;">422 Unprocessable Entity</span> | <span style="color: red;">非法 JSON、缺少或多余字段、非法 gid/属性/时间戳、重复属性名或权威未初始化</span> | <span style="color: red;">按输入表修正；用户保存的旧私钥不变</span> |
| <span style="color: red;">404 Not Found</span> | <span style="color: red;">请求路径错误或使用已关闭的旧路由；不是用户未登记</span> | <span style="color: red;">核对 BASE_URL、路径及代理转发配置</span> |
| <span style="color: red;">405 Method Not Allowed</span> | <span style="color: red;">请求方法不是 POST</span> | <span style="color: red;">改用 POST</span> |
| <span style="color: red;">500 Internal Server Error</span> | <span style="color: red;">私钥重新生成或序列化等内部异常</span> | <span style="color: red;">联系后端；重试会重新生成私钥</span> |


## 接口九：用户密钥撤销（API-09）

### 接口作用

调用 `DACF.KeyRevo(gp, gid, authMskChain, attributes, time)`，按提交的撤销属性后完整属性集合和时间戳重新签发私钥。

`attributes` 表示操作后应保留的完整属性集合。例：用户原来拥有 `ROLE:STUDENT@UT` 和 `DEGREE:PHD@UT`，只提交 `["ROLE:STUDENT@UT"]` 后，新私钥仅包含 ROLE 属性。仍可解密只要求 ROLE 的历史密文。

重新签发不会使已经导出的旧私钥自动失去离线解密能力，也不会重加密历史密文或自动更新链上 `access_pass`。

### 请求方式与路径

```http
POST /v1/algorithm/key-revoke
Content-Type: application/json
```

### 调用方/权限

业务上由可信密钥管理后台调用，并核验 `gid` 与调整后的 `attributes` 的授权关系。服务自身不验证任何接口令牌。

### 接口输入

| 参数           | JSON 类型                   | 是否必填 | 来源/示例                                   | 含义及约束                             |
| ------------ | ------------------------- | ---- | --------------------------------------- | --------------------------------- |
| `gid`        | string                    | 是    | API-05 的 `响应.user_key.gid`，如 `USER_001` | 非空的用户身份标识，区分大小写；                  |
| `attributes` | string[]                  | 是    | `["ROLE:STUDENT@UT"]`                   | 重新签发后的非空完整属性集合；                   |
| `time`       | integer / number / string | 是    | Unix 秒级整数，如 `1900000000`                | 本次签发时间戳；不能为布尔值、空字符串或非有限浮点数；无需晚于上次 |

属性格式为 `NAME:VALUE@AUTH`，格式和长度限制见接口五。所有属性权威必须已初始化；同一权威下同一属性名只能出现一次。`authMskChain` 由服务端加载，无需提交。

请求示例：移除 DEGREE 属性，保留 ROLE 属性。

```json
{
  "gid": "USER_001",
  "attributes": [
    "ROLE:STUDENT@UT"
  ],
  "time": 1900000000
}
```



### 接口输出

成功状态码：`200 OK`。

| 字段         | JSON 类型 | 含义及后续用途                                                                |
| ---------- | ------- | ---------------------------------------------------------------------- |
| `user_key` | object  | 本次撤销后重新签发的完整私钥，结构与 API-05 相同；包含 `gid`、`attr_names`、`sks`、`access_pass` |
| `updated`  | boolean | 成功时固定为 `true`，表示已完成撤销                                                  |



```json
{
  "user_key": {
    "gid": "USER_001",
    "attr_names": [
      "ROLE@UT"
    ],
    "sks": {
      "ROLE@UT": {
        "gid": "USER_001",
        "auth": "UT",
        "attr_name": "ROLE@UT",
        "K": {
          "group": "G2",
          "encoding": "charm-base64",
          "value": "<base64>"
        },
        "KP": {
          "group": "G1",
          "encoding": "charm-base64",
          "value": "<base64>"
        },
        "PartialAttributeKeyHash": "<64位SM3哈希>",
        "time": 1900000000
      }
    },
    "access_pass": "<聚合摘要的十进制字符串>"
  },
  "updated": true
}
```


### 常见错误

| <span style="color: red;">HTTP 状态码</span> | <span style="color: red;">原因</span> | <span style="color: red;">前端处理</span> |
| --- | --- | --- |
| <span style="color: red;">413 Payload Too Large</span> | <span style="color: red;">Content-Length 声明值或实际读取的请求体超过服务限制（含分块传输）</span> | <span style="color: red;">减少请求内容</span> |
| <span style="color: red;">422 Unprocessable Entity</span> | <span style="color: red;">非法 JSON、缺少或多余字段、非法 gid/属性/时间戳、重复属性名或权威未初始化</span> | <span style="color: red;">按输入表修正；空属性数组不受支持，用户保存的旧私钥不变</span> |
| <span style="color: red;">404 Not Found</span> | <span style="color: red;">请求路径错误或使用已关闭的旧路由；不是用户未登记</span> | <span style="color: red;">核对 BASE_URL、路径及代理转发配置</span> |
| <span style="color: red;">405 Method Not Allowed</span> | <span style="color: red;">请求方法不是 POST</span> | <span style="color: red;">改用 POST</span> |
| <span style="color: red;">500 Internal Server Error</span> | <span style="color: red;">私钥重新生成或序列化等内部异常</span> | <span style="color: red;">联系后端；重试会重新生成私钥</span> |



### Python 存储函数与 SQLite 自动创建

`uploaddata(sm4_ct, db_path=None)` 是 Python 函数，不是新增 HTTP 上传接口。



| 配置情况 | 存储位置与行为 |
| --- | --- |
| 显式传入 `db_path` | 使用该 SQLite 文件路径或 SQLAlchemy URL，优先于环境变量 |
| 未传 `db_path`，且 `CIPHERTEXT_DATABASE_URL` 非空 | 使用环境变量指定的数据库 |
| 两者均未提供，或环境变量为空/仅空白 | 使用进程当前工作目录的 `sm4_ciphertexts.db`；存在则复用，不存在则自动创建文件和表 |

默认库名称固定，不扫描或任选其他 SQLite 文件；使用其他文件名时显式配置地址。已有数据保留，缺失的表会补建。无效地址、权限不足或连接失败会抛出错误，不会静默切换到新库。MySQL/PostgreSQL 需预先创建数据库并安装驱动，程序只负责建表。

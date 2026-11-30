# DACF HTTP 接口交付说明

整个DACF运行的流程为

1. 调用DACF-01从属性权威$AA_i$中选举出CA

2. CA先后调用DACF-02和DACF-03完成实例化和全局初始化

3. 属性权威$AA_i$(包括CA)调用DACF-04完成属性权威初始化

4. 用户调用DACF-05将用户账号、DID 和 Fabric 身份关联起来

5. 管理员调用DACF-06登记用户属性

6. 用户调用DACF-07实现属性私钥签发操作

7. 数据拥有者调用DACF-08完成数据加密上传

8. 数据使用者调用DACF-09实现数据获取与服务端解密

9. 管理员或用户调用DACF-10查看上传及访问记录

10. 外部管理系统授权的操作人调用DACF-11停用或恢复用户

11. 管理系统可调用DACF-12，根据用户编号查询当前链上身份绑定关系

12. 管理系统可调用DACF-13，根据用户编号追溯历次成功上链的属性登记记录

13. 管理系统可调用DACF-14，根据用户编号追溯历次属性私钥签发对应的通行证、属性登记依据和交易编号

## 1. 接口范围与统一编号

| 统一编号 | 名称 | 方法和路径 | 功能                                                   |
|---|---|---|---|
| [DACF-01](#dacf-01) | 属性权威选举 | POST /v1/algorithm/genca | 初始化 AA 名单、推进选举时间、查看状态或模拟机构上下线 |
| [DACF-02](#dacf-02) | 实例化 | POST /v1/algorithm/instance | 可信管理后台读取算法配置 |
| [DACF-03](#dacf-03) | 全局参数初始化 | POST /v1/algorithm/global-setup | 可信管理后台读取持久化公共参数 |
| [DACF-04](#dacf-04) | 属性权威初始化 | POST /v1/algorithm/auth-setup | 可信管理后台创建指定属性权威，生成公钥和主私钥 |
| [DACF-05](#dacf-05) | 身份绑定 | POST /api/v1/identity-bindings | 将用户账号、DID 和 Fabric 身份关联起来 |
| [DACF-06](#dacf-06) | 登记用户属性 | POST /api/v1/identity-attributes | 管理系统授权调用者将用户完整属性哈希的集合登记到链上 |
| [DACF-07](#dacf-07) | 属性私钥签发、更新、撤销及通行证自动登记 | POST /api/v1/attribute-keys/issue | 返回用户私钥，并自动登记新通行证 |
| [DACF-08](#dacf-08) | 数据加密上传 | POST /api/v1/data/upload | 保存加密文件，并记录上传信息，关键信息上链 |
| [DACF-09](#dacf-09) | 数据获取与解密 | POST /api/v1/data/access | 解密后登记关键信息，解密成功后返回明文文件 |
| [DACF-10](#dacf-10) | 数据信息查询 | POST /api/v1/data/query | 查看文件上传信息，按可选时间范围筛选访问记录，进行信息溯源 |
| [DACF-11](#dacf-11) | 停用或恢复用户 | POST /api/v1/identity-status | 改变用户业务状态，保留操作记录 |
| [DACF-12](#dacf-12) | 身份绑定查询 | POST /api/v1/identity-bindings/query | 根据用户编号读取当前链上的 DID、Fabric 身份及绑定状态 |
| [DACF-13](#dacf-13) | 用户属性登记历史查询 | POST /api/v1/identity-attributes/history | 根据用户编号读取历次属性登记的完整哈希集合、操作者、时间和交易编号 |
| [DACF-14](#dacf-14) | 属性私钥签发历史查询 | POST /api/v1/attribute-keys/history | 根据用户编号读取历次签发、更新、撤销重签的链上审计记录 |

<a id="dacf-01"></a>

**统一接口编号：DACF-01。**

## DACF-01 属性权威选举

### 接口作用

在可信属性权威 AA 中选举出CA，返回当前可用中央权威 CA。初始所有节点为 `AA`，`term=0`，`CA=null`。AA 超时后成为 `candidate`，任期加一并自投一票；同任期每个 AA 只投一票，过半票当选。CA 定时发送心跳，故障后其余 AA 可在更高任期重选，旧 CA 恢复时退为 AA。健康 CA 不按固定秒数轮换；`term` 表示选举轮次。

### 请求方式与路径

```http
POST /v1/algorithm/genca
Content-Type: application/json
```

三种动作共用该路径，以请求体的 `action` 区分。

### 调用方/权限

通常由可信系统管理后台调用。

### 接口输入

各动作只接受下表列出的字段；多余字段或缺少必填字段均返回 `422`。

| 动作 `action` | 参数 | JSON 类型 | 是否必填 | 含义及约束 |
| --- | --- | --- | --- | --- |
| `init` | `authorities` | string[] | 是 | AA 名称不重复，名称为 1–128 位字母、数字、下划线、连字符或点号； |
| `init` | `time` | integer | 否 | 初始模拟毫秒基点，非负，默认 `0`；一般省略 |
| `init` | `election_timeout_min_ms` | integer | 否 | 随机选举超时下限，默认 `100`，至少 `100` |
| `init` | `election_timeout_max_ms` | integer | 否 | 随机选举超时上限，默认 `500`，至多 `500` |
| `init` | `heartbeat_interval_ms` | integer | 否 | 心跳间隔，默认 `50`，至少 `1` |
| `set-online` | `authority` | string | 是 | 已注册的 AA 名称，区分大小写 |
| `set-online` | `online` | boolean | 是 | `false` 模拟故障，`true` 模拟恢复 |
| `status` | 无 | — | — | 只传 `{"action":"status"}`，读取当前状态 |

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
| `instance_initialized` | boolean | 实例化接口是否已首次成功执行 |
| `instance_creator_ca` | string 或 null | 首次实例化时的 CA；历史状态可能为 `null` |
| `gp_initialized` | boolean | `gp` 是否已经创建或从旧数据库恢复 |
| `gp_creator_ca` | string 或 null | 首次创建 `gp` 时的 CA；历史状态可能为 `null` |
| `initialized_authorities` | string[] | 已完成属性权威初始化的机构名称 |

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

初始化后的响应示例：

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

达到首次随机选举超时后的响应示例：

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
{
  "error": {
    "code": "HTTP_409",
    "message": "CA simulation is already initialized; the roster is fixed.",
    "details": []
  }
}
```



<a id="dacf-02"></a>

**统一接口编号：DACF-02。**

## DACF-02 实例化

### 接口作用

类的实例化并返回当前服务的曲线和序列化配置，对应 `PairingGroup("MNT224")` 和 `DACF(groupObj, verbose=False)`。

服务启动时建立并恢复算法运行环境；此接口只返回 `curve`、`verbose`、`serialization`。

### 请求方式与路径

```http
POST /v1/algorithm/instance
```

完整请求地址：`BASE_URL/v1/algorithm/instance`。


### 调用方/权限

通常由CA调用。

### 接口输入

无

### 接口输出

成功状态码：`200 OK`。

| 字段 | JSON 类型 | 含义 | 用途 |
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
| 413 Payload Too Large     | Content-Length 声明值或实际读取的请求体超过服务限制（含分块传输）       | 移除请求体                             |
| 400 Bad Request | 非空内容不是有效且无歧义的 JSON，包括仅空白、非法 JSON、重复字段或非有限数值；由统一网关先拒绝 | 省略 body / data / json 参数，发送零字节请求体 |
| 422 Unprocessable Entity | 请求体为有效 JSON 但非零字节，例如 `{}`、`null`，包括分块传输的同类内容 | 省略 body / data / json 参数，发送零字节请求体 |
| 404 Not Found             | 请求路径错误或使用已关闭的旧路由                               | 核对 BASE_URL、路径及代理转发配置             |
| 405 Method Not Allowed    | 请求方法不是 POST                                    | 改用 POST                           |
| 500 Internal Server Error | 服务内部异常                                         | 提示服务故障并联系后端；此读取请求可重试              |

<a id="dacf-03"></a>

**统一接口编号：DACF-03。**

## DACF-03 全局参数初始化

### 接口作用

CA生成全局公共参数 `gp`，供机构初始化、用户密钥生成、加密和解密共用，对应原算法的 `scheme.GlobalSetup()`。

本 HTTP 接口返回服务端已经生成并保存的参数，不重复生成。首次启动服务且没有历史状态时，才生成第一套参数。

### 请求方式与路径

```http
POST /v1/algorithm/global-setup
```


### 调用方/权限

通常由CA调用。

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
| 413 Payload Too Large     | Content-Length 声明值或实际读取的请求体超过服务限制（含分块传输）       | 移除请求体                             |
| 400 Bad Request | 非空内容不是有效且无歧义的 JSON，包括仅空白、非法 JSON、重复字段或非有限数值；由统一网关先拒绝 | 省略 body / data / json 参数，发送零字节请求体 |
| 422 Unprocessable Entity | 请求体为有效 JSON 但非零字节，例如 `{}`、`null`，包括分块传输的同类内容 | 省略 body / data / json 参数，发送零字节请求体 |
| 404 Not Found             | 请求路径错误或使用已关闭的旧路由                               | 核对 BASE_URL、路径及代理转发配置             |
| 405 Method Not Allowed    | 请求方法不是 POST                                    | 改用 POST                           |
| 500 Internal Server Error | 参数读取、群元素序列化等内部异常                               | 提示服务故障并联系后端；此读取请求可重试              |

<a id="dacf-04"></a>

**统一接口编号：DACF-04。**

## DACF-04 属性权威初始化

### 接口作用

为一个属性权威生成公钥 `pk` 和主私钥 `msk`，对应原算法的 `scheme.AuthSetup(gp, name)`。

例如创建权威 UT 后，该权威可以负责 `ROLE:STUDENT@UT`、`DEGREE:PHD@UT` 等多个属性名，不需要为每个属性另建一个权威。服务端保存 pk 和 msk，后续自动调用。

### 请求方式与路径

```http
POST /v1/algorithm/auth-setup
Content-Type: application/json
```

### 调用方/权限

业务上应由可信属性权威后台调用。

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


本接口不是密钥查询接口：重复调用返回 409，不重新返回旧 msk。==后续接口会直接使用服务端保存的值，这一点主要涉及用户密钥生成过程中是否需要提供 authMskChain 输入，默认是从服务端读取主私钥。==

**<span style="color: black;">错误状态码与前端处理：</span>**

| <span style="color: black;">HTTP 状态码</span> | <span style="color: black;">原因</span> | <span style="color: black;">前端处理</span> |
| --- | --- | --- |
| <span style="color: black;">409 Conflict</span> | <span style="color: black;">相同 name 的权威已经存在</span> | <span style="color: black;">停止重复初始化，核对机构配置；不会返回旧 msk</span> |
| <span style="color: black;">413 Payload Too Large</span> | <span style="color: black;">Content-Length 声明值或实际读取的请求体超过服务限制（含分块传输）</span> | <span style="color: black;">减少请求内容，只提交 name</span> |
| <span style="color: black;">422 Unprocessable Entity</span> | <span style="color: black;">非法 JSON、缺少或多余字段，name 不是字符串、为空或全空白</span> | <span style="color: black;">按输入表修正请求</span> |
| <span style="color: black;">404 Not Found</span> | <span style="color: black;">请求路径错误或使用已关闭的旧路由</span> | <span style="color: black;">核对 BASE_URL、路径及代理转发配置</span> |
| <span style="color: black;">405 Method Not Allowed</span> | <span style="color: black;">请求方法不是 POST</span> | <span style="color: black;">改用 POST</span> |
| <span style="color: black;">500 Internal Server Error</span> | <span style="color: black;">机构密钥生成、序列化或数据库写入等内部异常</span> | <span style="color: black;">联系后端确认机构状态，避免自动重复创建</span> |

<a id="dacf-05"></a>

## DACF-05 身份绑定

### 5.1 用途和前置条件

`POST BASE_URL/api/v1/identity-bindings`，JSON。管理系统先确认 `userId` 的真实归属，再调用本接口。服务器为新用户生成 DID、申请 Fabric 证书，并在 链上建立用户编号与 DID、Fabric 身份的绑定。

用户必须保存首次成功响应中的 `didPrivateKey`；服务器不保存该私钥，也不提供找回或重复绑定取回功能。

### 5.2 输入参数

| 参数 | 类型 | 必填 | 说明 |
|---|---|---|---|
| userId | string | 是 | 1～128 位英文字母、数字或下划线；区分大小写。 |

### 5.3 请求示例

~~~http
POST /api/v1/identity-bindings
Content-Type: application/json
~~~

~~~json
{
    "userId":"USER_001"
}
~~~

请求只接受 `userId`，已有绑定时重复提交会返回 409。

### 5.4 内部步骤

1. 校验 `userId` 格式，重复注册报错。
2. 查询 链上绑定记录；已绑定时返回 `IDENTITY_ALREADY_BOUND`，不生成新 DID，也不返回原私钥。
3. 为新用户生成 Ed25519 密钥对，由公钥生成 `did:key`；DID 私钥只在本次请求处理中使用。
4. 向 Fabric CA 注册用户并申请证书，将 Fabric 证书和 Fabric 私钥保存到服务端。
5. 由 DACF 服务的 Fabric 身份调用 `BindIdentity(userId, did)`，建立一对一绑定并将状态设为 `ACTIVE`。
6. 确认绑定结果后返回 DID 和 `didPrivateKey`。

### 5.5 上链信息字段

本接口会进行上链操作。身份绑定主记录的状态键为 `IDENTITY_BINDING::<userId>`，字段如下：

| 字段 | 类型 | 说明 |
|---|---|---|
| userId | string | 用户编号。 |
| did | string | 服务器为用户生成的 `did:key`。 |
| identityId | string | Fabric 客户端身份标识，由 Fabric 证书解析得到。 |
| status | string | 初始为 `ACTIVE`。 |
| boundAt | string | Fabric 交易时间，UTC RFC3339 格式。 |

### 5.6 输出参数

HTTP 200，业务结果位于 data：

| 字段 | 类型 | 说明 |
|---|---|---|
| userId | string | 用户编号 |
| did | string | 绑定的 did:key |
| didPrivateKey | string | 用户保管的 DID 私钥，后续业务请求提交该值 |
| status | string | 新绑定为 ACTIVE |

### 5.7 响应示例

~~~json
{
  "code": 0,
  "message": "success",
  "data": {
    "userId": "USER_001",
    "did": "did:key:<用户DID>",
    "didPrivateKey": "<43字符Base64URL私钥>",
    "status": "ACTIVE"
  }
}
~~~

### 5.8 HTTP 状态码介绍

| HTTP 状态码 | code | 说明及处理 |
|---|---|---|
| 200 OK | `0` | 绑定成功；保存响应中的 `didPrivateKey`。 |
| 400 Bad Request | `INVALID_REQUEST` | `userId` 无效、缺少必填字段或请求包含额外字段；按输入参数修正。请求体格式错误也会映射为 400。 |
| 409 Conflict | `IDENTITY_ALREADY_BOUND` | `userId` 已有绑定，不能重复注册或取回原私钥；不要自动重试注册。 |
| 500 Internal Server Error | `WALLET_SAVE_FAILED` | Fabric 证书或私钥未能保存到服务端 |
| 502 Bad Gateway | `FABRIC_CA_REGISTER_FAILED` / `FABRIC_CA_ENROLL_FAILED` / `FABRIC_BIND_FAILED` | Fabric CA 或上链操作失败。提交结果可能尚未确认；先核查绑定状态，再决定是否重试，避免错误地重新注册。 |
| 413 Payload Too Large | `REQUEST_TOO_LARGE` | 请求体超过服务限制； |
| 404 Not Found / 405 Method Not Allowed | — | 路径不存在或请求方法不正确； |

<a id="dacf-06"></a>

## DACF-06 登记用户属性

### 6.1 用途和前置条件

本接口登记目标用户当前拥有的完整属性集合。管理系统负责认证调用者并确认其机构管理员权限。请求提供调用者的 `userId` 和 `didPrivateKey`，DACF 从私钥推导 DID，并核验其与该 userId 的链上绑定一致且状态为 ACTIVE。

属性集合写入后，本接口重复提交同一目标用户的完整集合会替换旧集合。属性私钥签发接口会读取本接口登记的集合，并在签发前进行精确比对。

### 6.2 输入参数

请求方式：`POST /api/v1/identity-attributes`，`Content-Type: application/json`。

| 参数 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `userId` | string | 是 | 调用者的用户编号 |
| `didPrivateKey` | string | 是 | 调用者did私钥 |
| `targetUserId` | string | 是 | 被登记属性的用户编号 |
| `attributes` | string[] | 是 | 用户最终的完整属性集合；不能重复属性或同一机构下重复属性名。 |

属性格式为 `NAME:VALUE@AUTH`。每项以 UTF-8 编码后计算 SHA-256；链上只保存排序后的哈希集合、交易时间和 txId，不保存属性明文。

属性集合不再设置固定的 100 项上限。实际可处理数量仍受 HTTP 请求大小、Fabric 区块/交易大小、链码执行资源和属性加密计算量限制；非常大的集合应先在目标环境压测。

### 6.3 请求示例

~~~json
{
  "userId": "manager_01",
  "didPrivateKey": "<该调用者的43字符Base64URL DID私钥>",
  "targetUserId": "ericcc",
  "attributes": ["ROLE:STUDENT@UT", "LEVEL:3@UT"]
}
~~~

`attributes` 必须是调用完成后希望保留的完整集合。删除属性时从数组中移除；修改属性时以新值替换旧值，随后整体提交新集合。

### 6.4 内部步骤

1. 校验 `userId`、`targetUserId`、属性数量、格式及重复项；拒绝重复属性和同一机构下重复属性名。
2. 从 `didPrivateKey` 推导调用者 DID。
3. 查询 `userId` 对应的 Fabric 身份绑定，确认绑定存在且状态为 `ACTIVE`。
4. 比较推导出的 DID 与绑定记录；不匹配时拒绝请求。
5. 对每个完整属性的 UTF-8 字节计算 SHA-256，并按字典序排列哈希。
6. 由 DACF 的 Fabric 服务身份调用链码，整体替换目标用户当前的属性哈希记录。
7. 返回目标用户、操作者编号、属性哈希、更新时间和交易编号。

### 6.5 上链信息字段

Fabric 状态键为 `IDENTITY_ATTRIBUTES::<targetUserId>`。每次调用以新的完整属性集合覆盖该状态键下的当前值，记录字段如下：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `userId` | string | 目标用户编号。 |
| `operatorUserId` | string | 发起登记的调用者编号。 |
| `attributeHashes` | string[] | 完整属性字符串的 SHA-256 哈希，按字典序排列。 |
| `updatedAt` | string | Fabric 交易时间，UTC RFC3339 格式。 |
| `txId` | string | Fabric 交易编号。 |

记录示例：

~~~json
{
  "userId": "ericcc",
  "operatorUserId": "manager_01",
  "attributeHashes": [
    "<ROLE:STUDENT@UT 的小写 SHA-256>",
    "<LEVEL:3@UT 的小写 SHA-256>"
  ],
  "updatedAt": "2026-11-04T00:00:00Z",
  "txId": "<Fabric交易编号>"
}
~~~

### 6.6 输出参数

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `operatorUserId` | string | 发起登记的调用者 userId。 |
| `targetUserId` | string | 属性记录对应的用户编号。 |
| `attributeHashes` | string[] | 按字典序排列的属性 SHA-256 哈希。 |
| `updatedAt` | string | Fabric 交易时间，UTC RFC3339 格式。 |
| `txId` | string | Fabric 交易编号。 |

### 6.7 响应示例

成功状态码：`200 OK`。

~~~json
{
  "code": 0,
  "message": "success",
  "data": {
    "operatorUserId": "manager_01",
    "targetUserId": "ericcc",
    "attributeHashes": ["<64位小写SHA-256>", "<64位小写SHA-256>"],
    "updatedAt": "2026-11-04T00:00:00Z",
    "txId": "<Fabric交易编号>"
  }
}
~~~

### 6.8 HTTP 状态码介绍

| HTTP 状态码 | code | 含义及处理 |
| --- | --- | --- |
| 200 OK | `0` | 属性集合已提交并返回链上记录。 |
| 400 Bad Request | `INVALID_REQUEST` | `userId`、`targetUserId` 或属性集合格式无效、属性重复或请求字段不合法；按字段说明修正请求。 |
| 401 Unauthorized | `DID_PRIVATE_KEY_INVALID` | DID 私钥格式无效；检查是否为原样保存的 43 字符 Base64URL 私钥。 |
| 403 Forbidden | `FABRIC_IDENTITY_NOT_BOUND` | 调用者没有 ACTIVE 的 Fabric 身份绑定；先核实用户状态及绑定。 |
| 403 Forbidden | `DID_BINDING_MISMATCH` | 私钥推导出的 DID 与 `userId` 的链上绑定不一致；核实调用者编号和私钥。 |
| 502 Bad Gateway | `FABRIC_IDENTITY_ATTRIBUTES_FAILED` / `FABRIC_BIND_FAILED` | Fabric 属性登记交易或身份绑定查询失败；结合 `message` 和链上当前记录核查后再决定是否重试。 |
| 413 Payload Too Large | `REQUEST_TOO_LARGE` | 请求体超过服务限制；精简请求后重试。 |
| 404 Not Found / 405 Method Not Allowed | — | 路径不存在或请求方法不正确；核对服务地址和路由，使用 POST。 |

<a id="dacf-07"></a>

## DACF-07 属性私钥签发及通行证自动登记

### 7.1 用途和前置条件

`POST BASE_URL/api/v1/attribute-keys/issue`，JSON。

**什么时候调用：**用户首次领取解密密钥，或管理系统调整用户属性后更新密钥。

**调用前准备：**用户已经绑定，状态为 ACTIVE；管理系统已批准本次完整属性列表，并通过登记用户属性接口将用户的最终完整属性集合登记到链上。领取用户需要提交自己的 didPrivateKey。

属性是否应授予该用户，由管理系统负责审批。接口先校验用户身份，并在调用原密钥算法之前，将请求属性集合的哈希集合与链上登记集合精确比对；只有集合完全一致才会继续签发。

签发接口的属性集合不再设置固定的 100 项上限；实际可处理数量仍受请求大小、Fabric 交易大小和属性加密计算资源限制。

**成功后做什么：**接口在属性私钥生成后直接登记通行证，用户保存完整 `user_key`。获取接口从 `user_key.access_pass` 计算链上比对所需的 `passportHash`。

每次调用都会生成新的属性私钥并登记对应通行证。服务端不保存或提供重新取回。

### 7.2 输入参数

| 参数 | 类型 | 必填 | 作用及约束 |
| --- | --- | --- | --- |
| userId | string | 是 | 领取用户，自动作为算法 gid，与 DID 绑定一致。 |
| operation | string | 是 | ISSUE、UPDATE 或 REVOKE。 |
| attributes | string[] | 是 | 本次最终完整属性集合 |
| didPrivateKey | string | 是 | 领取用户的 DID 私钥，须与 userId 的链上绑定一致。 |

### 7.3 请求示例

~~~json
{
  "userId": "READER_001",
  "operation": "ISSUE",
  "attributes": [
    "ROLE:ENGINEER@UT"
  ],
  "didPrivateKey": "<DACF-04返回的didPrivateKey>"
}
~~~

| operation | 用途 | attributes 含义 |
|---|---|---|
| ISSUE | 签发私钥 | 完整属性集合 |
| UPDATE | 重新签发 | 更新后的完整集合，不是新增项列表 |
| REVOKE | 调整后重新签发 | 剩余完整集合，不是待删除项列表 |

例如撤销 ROLE:ENGINEER@UT、保留 DEPARTMENT:STAFF@UT，应传 `["DEPARTMENT:STAFF@UT"]`。当前不能传空数组。同一个签发单位的同一种属性只能填写一个值，例如不能同时填写 ROLE:ENGINEER@UT 和 ROLE:STUDENT@UT。

### 7.4 内部步骤

1. 从 didPrivateKey 推导 DID，检查账号绑定及 ACTIVE 状态。
2. 从链上读取该用户当前登记的完整属性哈希集合。
3. 对请求中的每个完整属性计算哈希，并与链上集合比较；缺少登记或集合不完全一致时拒绝，不调用算法。
4. 根据已核验属性生成新的解密密钥，并从 `user_key.access_pass` 计算 `passportHash`。
5. 将通行证及签发审计信息在同一笔交易中登记到区块链。链码再次核对属性登记交易编号及完整属性哈希集合，防止签发期间属性变更导致审计依据不一致；并发提交还受 Fabric MVCC 校验约束。
6. 登记调用成功后，将完整 `user_key` 和 `REGISTERED` 状态返回给用户。
7. 用户负责保存响应中的完整 `user_key`。

### 7.5 上链信息字段

链上通行证记录字段如下：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `identityId` | string | Fabric 证书对应的身份标识，用于确定通行证归属。 |
| `mspId` | string | Fabric 成员服务提供者标识。 |
| `passportHash` | string | `user_key.access_pass` 的哈希小写十六进制摘要；链上不保存 `access_pass` 原文。 |
| `version` | integer | 该 Fabric 身份通行证版本；登记不同的新摘要时递增，相同摘要保持当前版本。 |
| `status` | string | 当前记录为 `ACTIVE`。 |
| `updatedAt` | string | Fabric 交易时间，UTC RFC3339 格式。 |
| `userId` | string | 此次签发对应的业务用户编号。 |
| `operation` | string | 本次请求的 ISSUE、UPDATE 或 REVOKE。 |
| `attributeHashes` | string[] | 本次签发依据的完整属性集合的 SHA-256 哈希，去重后按字典序排列。 |
| `attributeRegistrationTxId` | string | 本次签发依据的属性登记交易编号 |
| `txId` | string | 此次通行证登记的 Fabric 交易编号。 |

每次签发生成新的 `access_pass`，并登记为当前通行证。当前通行证、按身份保存的版本历史及 `ATTRIBUTE_KEY_HISTORY::<userId>::<20位补零版本号>` 审计记录在同一笔交易中写入。重复登记相同通行证摘要和相同审计元数据时不增加版本；相同摘要携带不同审计元数据时拒绝登记。

### 7.6 输出参数

HTTP 200 表示属性私钥已生成且通行证登记成功。算法返回的完整 `user_key` 原样保留；通行证版本由服务端维护，不在响应中重复返回。

| 字段（位于响应外层 data 内） | 类型 | 作用及后续用途 |
| --- | --- | --- |
| user_key | object | 完整属性私钥 |
| user_key.gid | string | 算法用户编号，等于 userId。 |
| user_key.attr_names | string[] | 属性名称列表，例如 ROLE@UT。用于描述密钥所含的属性名 |
| user_key.sks | object | 各个属性的密钥数据集合 |
| user_key.sks[属性名].gid | string | 这份属性密钥属于哪个用户。 |
| user_key.sks[属性名].auth | string | 这份属性由哪个单位签发，例如 UT。 |
| user_key.sks[属性名].attr_name | string | 属性名称，例如 ROLE@UT。 |
| user_key.sks[属性名].K | object | 算法生成的密钥数据，业务代码不用拆解，随完整 user_key 原样保存并在获取时提交。 |
| user_key.sks[属性名].KP | object | 算法生成的密钥数据，业务代码不用拆解，随完整 user_key 原样保存并在获取时提交。 |
| user_key.sks[属性名].PartialAttributeKeyHash | string | 这份属性密钥的内容指纹，获取服务用来检查密钥是否被改动。 |
| user_key.sks[属性名].time | integer | 这份属性密钥的生成时间，单位秒，保留算法返回的原值。 |
| user_key.access_pass | string | 密钥中的通行证原始标记，按字符串保存，不转成数字；服务端已返回对应的 passportHash。 |
| passport | object | 此次通行证登记结果，包含哈希与登记状态。 |
| passport.passportHash | string | 当前通行证标记的哈希摘要，对应链上登记值。 |
| passport.status | string | 固定为 `REGISTERED`，表示通行证已登记，可以继续使用。 |

### 7.7 响应示例

成功响应（HTTP 200）：

~~~json
{
  "code": 0,
  "message": "success",
  "data": {
    "user_key": {
      "gid": "READER_001",
      "attr_names": [
        "ROLE@UT"
      ],
      "sks": {
        "ROLE@UT": {
          "gid": "READER_001",
          "auth": "UT",
          "attr_name": "ROLE@UT",
          "K": {
            "group": "G2",
            "encoding": "charm-base64",
            "value": "<算法序列化群元素>"
          },
          "KP": {
            "group": "G1",
            "encoding": "charm-base64",
            "value": "<算法序列化群元素>"
          },
          "PartialAttributeKeyHash": "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
          "time": 1791960000
        }
      },
      "access_pass": "12345678901234567890"
    },
    "passport": {
      "passportHash": "6ed645ef0e1abea1bf1e4e935ff04f9e18d39812387f63cda3415b46240f0405",
      "status": "REGISTERED"
    }
  }
}
~~~


### 7.8 HTTP 状态码介绍

| HTTP 状态码 | code | 含义及处理 |
| --- | --- | --- |
| 200 OK | `0` | 密钥签发完成且通行证登记调用成功；保存完整 `user_key`。 |
| 400 Bad Request | `INVALID_REQUEST` / `INVALID_ATTRIBUTES` | 请求字段、属性数量或属性内容无效；按输入参数修正。 |
| 401 Unauthorized | `DID_PRIVATE_KEY_INVALID` | DID 私钥编码无效；检查是否为原样保存的 43 字符 Base64URL 私钥。 |
| 403 Forbidden | `DID_BINDING_MISMATCH` / `FABRIC_IDENTITY_INACTIVE` | DID 与用户绑定不符，或用户绑定不是 ACTIVE；核对用户编号、私钥和身份状态。 |
| 403 Forbidden | `ATTRIBUTES_NOT_REGISTERED` | 用户尚未通过 DACF-06 登记属性集合；先完成属性登记。 |
| 403 Forbidden | `ATTRIBUTE_SET_MISMATCH` | 本次申请属性与链上完整集合不完全一致；核实审批和登记内容。 |
| 409 Conflict | `ATTRIBUTE_REGISTRATION_CHANGED` | 签发期间属性登记已变更；重新读取当前属性并重新申请，不返回本次生成的私钥。 |
| 422 Unprocessable Entity | `ATTRIBUTE_KEY_ISSUANCE_FAILED` | 底层算法拒绝输入，例如属性格式或权威配置不满足要求；结合 `message` 修正。 |
| 502 Bad Gateway | `PASSPORT_REGISTRATION_FAILED` | 通行证登记调用失败；正常流程下登记成功后接口返回属性私钥。 |
| 502 Bad Gateway | `INVALID_FABRIC_RESPONSE` | 读取到的属性登记交易编号无效，不能建立可靠的审计关联；不调用算法。 |
| 503 Service Unavailable | `FABRIC_IDENTITY_UNAVAILABLE` / `FABRIC_IDENTITY_ATTRIBUTES_FAILED` | Fabric 身份或属性查询不可用 |
| 413 Payload Too Large | `REQUEST_TOO_LARGE` | 请求体超过服务限制；检查是否提交了非预期的大型字段。 |
| 404 Not Found / 405 Method Not Allowed | — | 路径不存在或请求方法不正确；核对服务地址和路由，使用 POST。 |

<a id="dacf-08"></a>

## DACF-08 数据加密上传

### 8.1 用途和前置条件

`POST BASE_URL/api/v1/data/upload`，文件上传表单。

**什么时候调用：**用户选择文件并填写访问策略后。

**调用前准备：**用户已绑定且为 ACTIVE。

**成功后做什么：**保存 dataId，以及上传者、策略和上传时间等信息；业务页面后续用 dataId 查询或获取文件。

### 8.2 输入参数

| 表单字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| userId | string | 是 | 上传者编号 |
| didPrivateKey | string | 是 | 上传者 DID 私钥 |
| policyStr | string | 是 | 文件访问策略 |
| file | file | 是 | 非空原文件，文件名不携带目录 |

### 8.3 请求示例

以下为表单请求示例

~~~bash
curl -X POST "${BASE_URL}/api/v1/data/upload" \
  -F "userId=OWNER_001" \
  -F "didPrivateKey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" \
  -F "policyStr=ROLE:ENGINEER@UT" \
  -F "file=@report.pdf"
~~~

### 8.4 内部步骤

1. 从 didPrivateKey 推导 DID，检查用户绑定、状态和文件大小。
2. 校验文件名、文件内容和访问策略。
3. 调用加密模块，把文件加密，并将加密后的文件保存到服务器数据库。
4. 生成文件的内容指纹，用于后续检查文件有没有被改动。
5. 关键信息记入区块链。
6. 返回上传结果。

### 8.5 上链信息字段

上传成功后，Fabric `DataRecord` 保存以下信息：

| 链上字段 | 作用 |
|---|---|
| `dataId` | 文件记录的唯一业务编号，用于定位和查询记录。 |
| `uploaderUserId` | 上传者的业务用户编号，用于归属和展示。 |
| `uploaderFabricIdentity` | 上传者的 Fabric 身份；链码核对它与当前交易提交者及用户绑定身份一致，用于身份审计。 |
| `storageUrl` | 服务内部的密文文件定位地址，例如 `api://ciphertexts/...` |
| `plainHash` | 原始文件字节的 SM3 哈希，取回并解密后用于检查明文完整性。 |
| `cipherHash` | 对解密元数据hybridCt计算得到的哈希，防止数据被篡改 |
| `timestamp` | 服务生成的 UTC 上传时间，记录业务上传时间。 |
| `hybridCt` | 解密元数据，包含 `key_ct`、`key_ct_hash`、`data_ct_addr`、`data_ct_hash` 四项。 |

### 8.6 输出参数

HTTP 201。

| 字段（位于响应外层 data 内） | 类型 | 作用及后续用途 |
| --- | --- | --- |
| dataId | string | 业务文件编号；获取和查询使用。 |
| uploaderUserId | string | 上传者管理系统用户编号，供归属展示。 |
| timestamp | string | 上传时间 |
| policyStr | string | 本次策略回显；策略明文不写入区块链。 |
| storageUrl | string | 内部 api://ciphertexts/{ciphertextId} 地址 |
| hybridCt | object | DACF 解密元数据，包含下列四项；写入链上 |
| hybridCt.key_ct | object | 策略加密数据，包含隐藏属性值后的 `policy_name` 和算法密文结构。 |
| hybridCt.key_ct_hash | string | `key_ct` 的哈希。 |
| hybridCt.data_ct_addr | string | SM4 密文在服务端数据库中的地址，例如 db://sm4_ciphertexts/1。 |
| hybridCt.data_ct_hash | string | SM4 密文内容的哈希，用于校验密文数据。 |

### 8.7 响应示例

~~~json
{
  "code": 0,
  "message": "success",
  "data": {
    "dataId": "data-11111111111111111111111111111111",
    "uploaderUserId": "OWNER_001",
    "timestamp": "2026-10-14T10:00:00Z",
    "policyStr": "ROLE:ENGINEER@UT",
    "storageUrl": "api://ciphertexts/22222222222222222222222222222222",
    "hybridCt": {
      "key_ct": {
        "policy_name": "ROLE@UT",
        "C0": {
          "group": "GT",
          "encoding": "charm-base64",
          "value": "<算法序列化群元素>"
        },
        "C1": {
          "ROLE@UT": {
            "group": "GT",
            "encoding": "charm-base64",
            "value": "<算法序列化群元素>"
          }
        },
        "C2": {
          "ROLE@UT": {
            "group": "G1",
            "encoding": "charm-base64",
            "value": "<算法序列化群元素>"
          }
        },
        "C3": {
          "ROLE@UT": {
            "group": "G1",
            "encoding": "charm-base64",
            "value": "<算法序列化群元素>"
          }
        },
        "C4": {
          "ROLE@UT": {
            "group": "G2",
            "encoding": "charm-base64",
            "value": "<算法序列化群元素>"
          }
        }
      },
      "key_ct_hash": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
      "data_ct_addr": "db://sm4_ciphertexts/1",
      "data_ct_hash": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
    }
  }
}
~~~

### 8.8 HTTP 状态码介绍

| HTTP | code | 含义及处理 |
| --- | --- | --- |
| 201 | 0 | 上传和链上登记成功；保存响应中的 dataId。 |
| 400 | INVALID_REQUEST | 空文件、DID 私钥字段或其他业务字段无效。 |
| 401 | DID_PRIVATE_KEY_INVALID | DID 私钥编码无效。 |
| 403 | FABRIC_IDENTITY_NOT_BOUND / FABRIC_IDENTITY_INACTIVE / DID_NOT_BOUND | 未绑定、停用或 DID 不一致。 |
| 413 | UPLOAD_TOO_LARGE / REQUEST_TOO_LARGE | 文件或整个请求超限。 |
| 400 / 422 / 503 等 | ENCRYPTION_FAILED | 文件名、策略、属性签发单位或加密模块运行状态异常，结合 message 排查。 |
| 502 | STORAGE_UPLOAD_FAILED / FABRIC_DATA_UPLOAD_FAILED | 保存密文或登记上传信息失败。 |
| 503 | FABRIC_IDENTITY_UNAVAILABLE / STATE_STORAGE_UNAVAILABLE | 服务端身份或状态存储不可用。 |

<a id="dacf-09"></a>

## DACF-09 数据获取与解密

### 9.1 用途和前置条件

`POST BASE_URL/api/v1/data/access`，JSON。用户已绑定且为 ACTIVE，持有该账号的 DID 私钥和完整属性私钥；服务端从 `userKey.access_pass` 计算 `passportHash`，并核对链上当前有效通行证。

### 9.2 输入参数

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| userId | string | 是 | 当前用户，与 userKey.gid 和链上绑定一致 |
| didPrivateKey | string | 是 | 当前用户 DID 私钥 |
| dataId | string | 是 | 业务文件编号，非空，最长 256 字符 |
| userKey | object | 是 | DACF-07 返回的完整 user_key，保留全部原生字段和值；服务端用其中的 `access_pass` 计算 `passportHash` |

### 9.3 请求构造

~~~http
POST /api/v1/data/access
Content-Type: application/json
~~~

以下为字段格式示例：

~~~json
{
  "userId": "READER_001",
  "didPrivateKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
  "dataId": "data-11111111111111111111111111111111",
  "userKey": {
    "gid": "READER_001",
    "attr_names": [
      "ROLE@UT"
    ],
    "sks": {
      "ROLE@UT": {
        "gid": "READER_001",
        "auth": "UT",
        "attr_name": "ROLE@UT",
        "K": {
          "group": "G2",
          "encoding": "charm-base64",
          "value": "U0lNVUxBVEVELUtFWQ=="
        },
        "KP": {
          "group": "G1",
          "encoding": "charm-base64",
          "value": "U0lNVUxBVEVELUtQ"
        },
        "PartialAttributeKeyHash": "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
        "time": 1791960000
      }
    },
    "access_pass": "12345678901234567890"
  }
}
~~~

### 9.4 内部步骤

1. 从 didPrivateKey 推导 DID，确认它与 userId 的链上绑定一致。
2. 确认用户为 ACTIVE，服务器持有匹配的 Fabric 证书。
3. 检查属性私钥结构、完整性及 gid 是否属于该 userId；从 `userKey.access_pass` 计算哈希得到 `passportHash`，并用它核验链上当前通行证。
4. 以用户 Fabric 身份执行只读链码 `CheckDataAccess`：确认通行证为链上当前有效版本，读取 dataId 对应的上传信息。
5. 读取密文及加密后的对称密钥，核对链上摘要；调用原算法完成解密，校验恢复文件的 SM3 摘要。
6. 解密成功，调用 `RecordDataAccessResult` 登记 SUCCESS；读取、校验或解密失败，则登记 FAILED 和固定错误码。链码在登记时再次核验身份状态和最新通行证。
7. 确认 SUCCESS 交易成功提交后，返回原文件；FAILED 已确认则返回相应 JSON 错误和访问记录。

### 9.5 上链信息字段

完成前置校验后，接口会在解密成功或失败时写入访问记录：

| 链上字段 | 作用 |
|---|---|
| `userId` | 本次获取文件的用户编号。 |
| `dataId` | 被获取文件的编号。 |
| `timestamp` | Fabric 交易时间，UTC。 |
| `fabricIdentity` | 提交访问结果交易的 Fabric 身份。 |
| `result` | `SUCCESS` 表示解密及完整性检查成功；`FAILED` 表示处理失败。 |
| `errorCode` | 成功时为空字符串；失败时为固定错误码。 |
| `txId` | 本次访问结果交易编号。 |

### 9.6 输出参数

HTTP 200，Content-Type 为 application/octet-stream，响应体为原文件字节。

| 响应头 | 含义 |
|---|---|
| Content-Type: application/octet-stream | 二进制文件 |
| Content-Disposition | 附件文件名，UTF-8 编码 |
| Cache-Control: no-store | 不缓存业务响应 |
| X-Data-Id | 本次文件编号 |
| X-Access-Result: SUCCESS | 服务端已解密并核验成功 |
| X-Access-TxId | 已确认的访问记录交易编号 |

### 9.7 响应示例

解密成功时，HTTP 200 返回二进制文件，响应头示例如下：

~~~http
Content-Type: application/octet-stream
Content-Disposition: attachment; filename*=UTF-8''report.pdf
Cache-Control: no-store
X-Data-Id: data-11111111111111111111111111111111
X-Access-Result: SUCCESS
X-Access-TxId: 8b2f...a731
~~~

例如属性不足时，HTTP 403：

~~~json
{
  "code": "DECRYPTION_DENIED",
  "message": "attribute key cannot decrypt this file",
  "data": {
    "access": {
      "userId": "READER_001",
      "dataId": "data-example",
      "timestamp": "2026-10-19T00:00:00Z",
      "fabricIdentity": "<获取者Fabric身份>",
      "result": "FAILED",
      "errorCode": "DECRYPTION_DENIED",
      "txId": "<已确认交易编号>"
    }
  }
}
~~~

### 9.8 HTTP 状态码介绍

| 状态码 | HTTP | 含义 |
|---|---|---|
| 0 | 200 | 解密和文件校验成功，访问成功记录已上链，响应体为原文件字节 |
| INVALID_REQUEST / USER_KEY_INVALID | 400 | 缺少字段、请求格式错误或属性私钥不合法 |
| DID_PRIVATE_KEY_INVALID | 401 | DID 私钥编码无效 |
| FABRIC_IDENTITY_NOT_BOUND / FABRIC_IDENTITY_INACTIVE / DID_BINDING_MISMATCH / FABRIC_IDENTITY_MISMATCH | 403 | 用户未绑定、被停用，或 DID、Fabric 身份与绑定不一致 |
| USER_KEY_IDENTITY_MISMATCH / PASSPORT_KEY_MISMATCH | 403 | 私钥属于其他账号，或 userKey 中的通行证与链上摘要不匹配 |
| PASSPORT_NOT_CURRENT / PASSPORT_NOT_REGISTERED | 403 | 通行证过期或尚未登记 |
| DATA_NOT_FOUND | 404 | dataId 不存在 |
| DECRYPTION_DENIED | 403 | 属性不满足策略，失败记录已确认时附 data.access |
| CIPHERTEXT_NOT_FOUND | 404 | 对应链下密文丢失 |
| CIPHERTEXT_INTEGRITY_FAILED / INVALID_CIPHERTEXT_PACKAGE / PLAINTEXT_INTEGRITY_FAILED / UNSUPPORTED_STORAGE_URL | 409 | 密文、恢复文件校验失败，或记录的存储地址不受支持 |
| REQUEST_TOO_LARGE | 413 | JSON 请求体超过 2 MiB，前置拒绝，不登记解密结果 |
| FILE_TOO_LARGE | 413 | 恢复文件超过服务配置的大小限制，失败登记确认后附 data.access |
| DECRYPTION_FAILED | 500 | 其他解密处理错误 |
| ACCESS_AUDIT_FAILED | 502 | 结果登记或确认失败，不返回明文，data=null |
| FABRIC_DATA_ACCESS_FAILED / INVALID_FABRIC_RESPONSE | 502 | 链上检查调用失败或返回数据不符合预期 |
| FABRIC_IDENTITY_UNAVAILABLE / CIPHERTEXT_STORAGE_UNAVAILABLE | 503 | Fabric 身份、解密服务或密文存储不可用 |

<a id="dacf-10"></a>

## DACF-10 数据信息查询

### 10.1 用途和前置条件

`POST BASE_URL/api/v1/data/query`，JSON。

**什么时候调用：**页面要展示谁上传了文件、什么时候上传、哪些用户获取过它，或审计某个时间范围内该文件的访问记录时。

**调用前准备：**已知 dataId；查询者已经绑定且状态为 ACTIVE。

**成功后做什么：**用 data 展示上传信息，用 accesses 展示符合时间条件的访问记录，按访问时间从新到旧排列。

### 10.2 输入参数

| 参数 | 类型 | 必填 | 作用及约束 |
| --- | --- | --- | --- |
| userId | string | 是 | 发起查询的人，不是用来筛选访问列表的条件。 |
| dataId | string | 是 | 目标业务文件编号，非空，最长 256 字符。 |
| didPrivateKey | string | 是 | 查询用户的 DID 私钥，须与请求 userId 的链上绑定一致。 |
| startTime | string / null | 否 | 访问记录开始时间，包含此时刻。固定格式 `YYYY-MM-DD HH:mm:ss` |
| endTime | string / null | 否 | 访问记录结束时间，不包含此时刻。格式同 startTime，必须晚于 startTime。 |

`startTime`、`endTime` 都不传或都为空时，返回该文件的全部访问记录；

### 10.3 请求示例

~~~json
{
  "userId": "READER_001",
  "dataId": "data-11111111111111111111111111111111",
  "didPrivateKey": "<查询者DID私钥>",
  "startTime": "2026-10-14 00:00:00",
  "endTime": "2026-10-15 00:00:00"
}
~~~

### 10.4 内部步骤

1. 校验时间参数；两个时间都为空时不设时间限制，非空时按时间解析，并检查起止顺序。
2. 根据 didPrivateKey 核对用户 DID 绑定和账号状态。
3. 根据 dataId 从区块链读取文件上传信息及已有访问记录。
4. API 根据每条访问记录的 timestamp 筛选，包含开始、不包含结束，按实际访问时间从新到旧排列。
5. 返回原有文件信息及筛选后的访问记录，不新增访问记录。

### 10.5 链上读取字段

本接口只读区块链，不写入新记录。查询结果包含目标文件的 `DataRecord` 和该文件已有的访问记录：

| 记录 | 字段 | 说明 |
| --- | --- | --- |
| DataRecord | `dataId`、`uploaderUserId`、`uploaderFabricIdentity` | 文件编号、上传者用户编号及 Fabric 身份。 |
| DataRecord | `storageUrl`、`plainHash`、`cipherHash`、`timestamp` | 密文存储地址、明文哈希、密文元数据哈希及上传时间。 |
| DataRecord | `hybridCt` | 加密元数据对象，含 `key_ct`、`key_ct_hash`、`data_ct_addr`、`data_ct_hash`； |
| AccessRecord | `userId`、`dataId`、`timestamp`、`fabricIdentity` | 获取者、文件编号、访问时间及访问者 Fabric 身份。 |
| AccessRecord | `result`、`errorCode`、`txId` | 访问结果、失败码及交易编号。 |

### 10.6 输出参数

HTTP 200。

| 字段（位于响应外层 data 内） | 类型 | 说明 |
| --- | --- | --- |
| data | object | 文件的链上记录 |
| accesses | object[] | 符合时间条件的文件访问记录，按访问时间从新到旧排列；没有匹配记录时返回空数组。 |

### 10.7 响应示例

示例中的 `hybridCt.key_ct` 仅展示结构，完整算法密文对象见 DACF-08 的上传响应示例。

~~~json
{
  "code": 0,
  "message": "success",
  "data": {
    "data": {
      "dataId": "data-11111111111111111111111111111111",
      "uploaderUserId": "OWNER_001",
      "uploaderFabricIdentity": "<上传者Fabric身份>",
      "storageUrl": "api://ciphertexts/22222222222222222222222222222222",
      "plainHash": "sm3:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "cipherHash": "sha256:71565f98df635d111018391a8f258872c724863e022206c90bf2ef21f5f89d44",
      "timestamp": "2026-10-14T10:00:00Z",
      "hybridCt": {
        "key_ct": {
          "policy_name": "ROLE@UT",
          "C0": {"group": "GT", "encoding": "charm-base64", "value": "<算法序列化群元素>"}
        },
        "key_ct_hash": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        "data_ct_addr": "db://sm4_ciphertexts/1",
        "data_ct_hash": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
      }
    },
    "accesses": [
      {
        "userId": "READER_001",
        "dataId": "data-11111111111111111111111111111111",
        "timestamp": "2026-10-14T10:05:00Z",
        "fabricIdentity": "<获取者Fabric身份>",
        "result": "SUCCESS",
        "errorCode": "",
        "txId": "<交易编号>"
      }
    ]
  }
}
~~~

### 10.8 HTTP 状态码介绍

| HTTP | code | 含义及处理 |
| --- | --- | --- |
| 400 | INVALID_REQUEST | 用户、文件编号或证明不符合要求，或仅传一个有效时间、时间类型或格式无效、日期不存在、开始时间不早于结束时间。 |
| 401 | DID_PRIVATE_KEY_INVALID | DID 私钥编码无效。 |
| 403 | FABRIC_IDENTITY_NOT_BOUND / FABRIC_IDENTITY_INACTIVE / DID_BINDING_MISMATCH | 绑定或身份状态无效。 |
| 404 | FABRIC_DATA_QUERY_FAILED | 目标文件记录不存在；该 code 在其他查询故障下也可能以 502 返回，需结合 HTTP 状态。 |
| 502 | FABRIC_DATA_QUERY_FAILED / INVALID_FABRIC_RESPONSE | 区块链中查询、响应结构或访问记录时间异常；不返回部分结果。 |
| 503 | FABRIC_IDENTITY_UNAVAILABLE / STATE_STORAGE_UNAVAILABLE | 服务器内部用户身份或运行状态异常 |

<a id="dacf-11"></a>

## DACF-11 身份状态管理

### 11.1 用途和前置条件

`POST BASE_URL/api/v1/identity-status`，JSON。

**什么时候调用：**管理系统授权的操作人需要停用某个用户，或恢复其使用权限时。

**调用前准备：**管理系统已完成操作人授权，并取得该操作人已绑定的 DID 私钥。DACF 不区分管理员身份；管理系统负责控制本接口的调用权限。

**成功后做什么：**更新页面上的用户状态，并保存返回的操作记录。

DACF 根据请求 userId 查询链上绑定，并核验其 DID 私钥对应的 DID 与 ACTIVE 绑定一致。

### 11.2 输入参数

| 参数 | 类型 | 必填 | 作用及约束 |
| --- | --- | --- | --- |
| userId | string | 是 | 操作人用户编号 |
| targetUserId | string | 是 | 已绑定的目标用户 |
| status | string | 是 | 目标状态 ACTIVE 或 INACTIVE。 |
| reason | string | 是 | 变更原因，写入区块链中操作记录。 |
| didPrivateKey | string | 是 | 操作人 userId 对应的 DID 私钥。 |

### 11.3 请求示例

~~~json
{
  "userId": "operator_001",
  "targetUserId": "READER_001",
  "status": "INACTIVE",
  "reason": "业务权限停用",
  "didPrivateKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
}
~~~

### 11.4 内部步骤

1. 从 didPrivateKey 推导 DID，并核对请求 userId 的链上绑定和 ACTIVE 状态。
2. 检查目标用户、目标状态和变更原因。
3. 修改目标用户的使用状态。
4. 把修改前后状态、原因、操作人 userId、Fabric 服务提交身份、时间和操作编号记入区块链。
5. 返回结果供管理系统展示和留存。

### 11.5 上链信息字段

接口会更新目标用户绑定记录中的 `status`，并写入一条状态操作记录：

| 链上字段 | 作用 |
|---|---|
| `userId` | 被变更目标的用户编号，对应请求 `targetUserId`。 |
| `previousStatus` | 变更前状态。 |
| `status` | 变更后的 `ACTIVE` 或 `INACTIVE`。 |
| `reason` | 操作人填写的变更原因。 |
| `operatorUserId` | 发起操作的用户编号，对应请求 `userId`。 |
| `operatorFabricIdentity` | 提交 Fabric 交易的服务身份。 |
| `timestamp` | Fabric 交易时间，UTC。 |
| `txId` | 状态操作交易编号。 |

### 11.6 输出参数

HTTP 200。

| 字段（位于响应外层 data 内） | 类型 | 作用及后续用途 |
| --- | --- | --- |
| userId | string | 被变更目标编号，对应请求 targetUserId；与请求 userId 的操作人含义不同。 |
| previousStatus | string | 变更前的身份状态。 |
| status | string | 变更后的 ACTIVE 或 INACTIVE。 |
| reason | string | 操作人填写的修改原因，保存在操作记录中。 |
| operatorUserId | string | 操作人 userId，与请求中的 userId 一致。 |
| operatorFabricIdentity | string | 提交 Fabric 交易的服务身份标识，与操作人 DID 分开记录。 |
| timestamp | string | 本次状态修改记录的时间；末尾 Z 表示 UTC 时间，北京时间需要加 8 小时。 |
| txId | string | 本次状态修改的 Fabric 交易编号。 |

### 11.7 响应示例

~~~json
{
  "code": 0,
  "message": "success",
  "data": {
    "userId": "READER_001",
    "previousStatus": "ACTIVE",
    "status": "INACTIVE",
    "reason": "业务权限停用",
    "operatorUserId": "operator_001",
    "operatorFabricIdentity": "<DACF服务Fabric身份>",
    "timestamp": "2026-10-14T10:10:00Z",
    "txId": "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
  }
}
~~~

### 11.8 HTTP 状态码介绍

| HTTP | code | 含义及处理 |
| --- | --- | --- |
| 200 | 0 | 状态修改成功，返回目标状态及操作记录。 |
| 400 | INVALID_REQUEST | 目标、状态或原因无效。 |
| 401 | DID_PRIVATE_KEY_INVALID | DID 私钥编码无效。 |
| 403 | FABRIC_IDENTITY_NOT_BOUND | 操作人没有链上绑定。 |
| 403 | FABRIC_IDENTITY_INACTIVE | 操作人的链上身份已停用。 |
| 403 | DID_BINDING_MISMATCH | 私钥对应的 DID 与操作人绑定不一致。 |
| 502 | FABRIC_IDENTITY_STATUS_FAILED / FABRIC_BIND_FAILED | 目标用户不存在，或 Fabric 状态变更、绑定查询失败。 |
| 503 | FABRIC_IDENTITY_UNAVAILABLE | DACF 服务 Fabric 身份不可用。 |

<a id="dacf-12"></a>

## DACF-12 身份绑定查询

### 12.1 用途和前置条件

`POST BASE_URL/api/v1/identity-bindings/query`，JSON。

**什么时候调用：**身份绑定后确认结果，或管理系统需要查看某个用户编号对应的 DID、Fabric 身份、当前状态和绑定时间时。

**调用前准备：**管理系统已完成操作人对此查询的权限校验。请求中的 `userId` 和 `didPrivateKey` 属于操作人，`targetUserId` 是待查询的目标用户；操作人的 DID 必须与其 ACTIVE 链上绑定一致。

**成功后做什么：**展示链上实际保存的绑定关系。

### 12.2 输入参数

| 参数 | 类型 | 必填 | 作用及约束 |
| --- | --- | --- | --- |
| userId | string | 是 | 发起查询的操作人编号 |
| didPrivateKey | string | 是 | 操作人 userId 对应的 DID 私钥，用于核验操作人身份 |
| targetUserId | string | 是 | 待查询绑定关系的目标用户编号 |

### 12.3 请求示例

~~~http
POST /api/v1/identity-bindings/query
Content-Type: application/json
~~~

~~~json
{
  "userId": "operator_001",
  "didPrivateKey": "<操作人DID私钥>",
  "targetUserId": "USER_001"
}
~~~

### 12.4 内部步骤

1. 校验操作人和目标用户编号以及请求字段，并从 didPrivateKey 解析操作人 DID。
2. 读取操作人的链上绑定，要求其为 ACTIVE 且 DID 一致。
3. 使用服务端已有 Fabric 查询身份，调用链码 `GetIdentityBinding(targetUserId)`。
4. 从链上读取目标用户的当前绑定记录；明确不存在时返回 404，查询故障返回 502。
5. 返回目标用户绑定关系和当前状态。

### 12.5 链上读取字段

链上状态键为 `IDENTITY_BINDING::<userId>`，读取字段如下：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| userId | string | 被查询目标用户编号，对应请求 targetUserId。 |
| did | string | 用户绑定的 did:key。 |
| identityId | string | Fabric 客户端身份标识。 |
| status | string | 用户当前状态，ACTIVE 或 INACTIVE。 |
| boundAt | string | 最初绑定时的 Fabric 交易时间。 |

### 12.6 输出参数

HTTP 200，沿用 `code`、`message`、`data` 响应结构。

| 字段（位于响应外层 data 内） | 类型 | 作用及后续用途 |
| --- | --- | --- |
| userId | string | 查询到的目标业务用户编号，与请求 targetUserId 一致。 |
| did | string | 与该用户编号绑定的 DID。 |
| identityId | string | 与该用户编号绑定的 Fabric 身份标识。 |
| status | string | 当前 ACTIVE 或 INACTIVE 状态；停用不影响本接口查询。 |
| boundAt | string | 最初绑定时间 |

### 12.7 响应示例

~~~json
{
  "code": 0,
  "message": "success",
  "data": {
    "userId": "USER_001",
    "did": "did:key:<用户DID>",
    "identityId": "<用户Fabric身份标识>",
    "status": "ACTIVE",
    "boundAt": "2026-11-18T06:00:00Z"
  }
}
~~~

未绑定时返回 HTTP 404：

~~~json
{
  "code": "IDENTITY_BINDING_NOT_FOUND",
  "message": "identity binding not found for userId USER_001",
  "data": null
}
~~~

### 12.8 HTTP 状态码介绍

| HTTP | code | 含义及处理 |
| --- | --- | --- |
| 200 | 0 | 查询成功，返回当前链上绑定关系；ACTIVE 和 INACTIVE 均可返回。 |
| 400 | INVALID_REQUEST | 操作人或目标用户编号缺失、类型或格式错误，或包含额外字段。 |
| 401 | DID_PRIVATE_KEY_INVALID | 操作人 DID 私钥编码无效。 |
| 403 | FABRIC_IDENTITY_NOT_BOUND / FABRIC_IDENTITY_INACTIVE / DID_BINDING_MISMATCH | 操作人没有 ACTIVE 绑定，或请求的 DID 私钥与操作人绑定不一致。 |
| 404 | IDENTITY_BINDING_NOT_FOUND | 链上没有该用户编号的绑定记录。 |
| 502 | FABRIC_IDENTITY_BINDING_QUERY_FAILED | Fabric 查询超时、节点或通道故障、服务查询身份配置异常，或底层响应无法解析。 |
| 502 | INVALID_FABRIC_RESPONSE | 返回记录字段不完整、用户编号不一致或状态值无效；不应当作未绑定。 |

<a id="dacf-13"></a>

## DACF-13 用户属性登记历史查询

### 13.1 用途和前置条件

`POST BASE_URL/api/v1/identity-attributes/history`，JSON。

**什么时候调用：**审计某个用户的属性曾由谁登记、何时变更，以及每次登记后的完整属性哈希集合和对应交易编号。

**调用前准备：**管理系统已完成操作人对此查询的权限校验。请求中的 `userId` 和 `didPrivateKey` 属于操作人，`targetUserId` 是待审计用户；操作人的 DID 必须与其 ACTIVE 链上绑定一致。

**成功后做什么：**展示历次成功上链的登记记录；按 `updatedAt` 从早到晚排列，同一时间内保留账本中的交易先后顺序。对比相邻记录的哈希集合，可查看新增或移除的属性哈希。

### 13.2 输入参数

| 参数 | 类型 | 必填 | 作用及约束 |
| --- | --- | --- | --- |
| userId | string | 是 | 发起查询的操作人编号 |
| didPrivateKey | string | 是 | 操作人 userId 对应的 DID 私钥，用于核验操作人身份。 |
| targetUserId | string | 是 | 待审计的目标用户编号 |

### 13.3 请求示例

~~~http
POST /api/v1/identity-attributes/history
Content-Type: application/json
~~~

~~~json
{
  "userId": "operator_001",
  "didPrivateKey": "<操作人DID私钥>",
  "targetUserId": "USER_001"
}
~~~

### 13.4 内部步骤

1. 校验操作人和目标用户编号及请求字段，并从 didPrivateKey 解析操作人 DID。
2. 核验操作人有 ACTIVE 链上绑定且 DID 一致。
3. 使用服务端已有 Fabric 查询身份，调用链码 `GetIdentityAttributesHistory(targetUserId)`。
4. 使用 `GetHistoryForKey` 读取 `IDENTITY_ATTRIBUTES::<targetUserId>` 的历史值，每条记录对应一次成功提交的属性登记；删除状态键本身不作为属性登记返回。
5. 核对记录中的目标用户编号、交易编号和登记时间与历史交易一致，按时间排序，同一时间保留账本先后顺序。
6. 返回所有登记记录；没有记录时返回空数组，读取或校验失败时返回错误，不返回已读取的部分历史。

### 13.5 链上读取字段

读取状态键 `IDENTITY_ATTRIBUTES::<userId>` 的历史值及历史交易信息：

| 链上字段 | 类型 | 说明 |
| --- | --- | --- |
| userId | string | 本条登记对应的目标用户编号，与请求 targetUserId 一致。 |
| operatorUserId | string | 属性登记接口校验并记录的业务操作者编号。 |
| attributeHashes | string[] | 本次登记后完整属性集合的 SHA-256 哈希，按字典序排列。 |
| updatedAt | string | 本次登记的 Fabric 交易时间，UTC RFC3339 格式。 |
| txId | string | 本次登记的 Fabric 交易编号。 |

### 13.6 输出参数

HTTP 200，沿用 `code`、`message`、`data` 响应结构。

| 字段（位于响应外层 data 内） | 类型 | 作用及后续用途 |
| --- | --- | --- |
| userId | string | 本次查询的目标用户编号。 |
| records | object[] | 历次成功登记的记录；没有历史时为 []。 |
| records[].targetUserId | string | 本条登记的目标用户编号，与外层 userId 一致。 |
| records[].operatorUserId | string | 本条登记的业务操作者编号。 |
| records[].attributeHashes | string[] | 登记后的完整属性哈希集合 |
| records[].updatedAt | string | 本条登记时间 |
| records[].txId | string | 本条登记的 Fabric 交易编号。 |

### 13.7 响应示例

~~~json
{
  "code": 0,
  "message": "success",
  "data": {
    "userId": "USER_001",
    "records": [
      {
        "operatorUserId": "manager_01",
        "targetUserId": "USER_001",
        "attributeHashes": ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],
        "updatedAt": "2026-11-18T06:00:00Z",
        "txId": "1111111111111111111111111111111111111111111111111111111111111111"
      },
      {
        "operatorUserId": "manager_02",
        "targetUserId": "USER_001",
        "attributeHashes": ["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"],
        "updatedAt": "2026-11-18T06:05:00Z",
        "txId": "2222222222222222222222222222222222222222222222222222222222222222"
      }
    ]
  }
}
~~~

没有登记历史时仍返回 HTTP 200：

~~~json
{
  "code": 0,
  "message": "success",
  "data": {
    "userId": "USER_001",
    "records": []
  }
}
~~~

### 13.8 HTTP 状态码介绍

| HTTP | code | 含义及处理 |
| --- | --- | --- |
| 200 | 0 | 查询成功；返回全部登记记录，没有历史时 records 为 []。 |
| 400 | INVALID_REQUEST | 操作人或目标用户编号缺失、类型或格式无效，或包含额外字段。 |
| 401 | DID_PRIVATE_KEY_INVALID | 操作人 DID 私钥编码无效。 |
| 403 | FABRIC_IDENTITY_NOT_BOUND / FABRIC_IDENTITY_INACTIVE / DID_BINDING_MISMATCH | 操作人没有 ACTIVE 绑定，或请求的 DID 私钥与操作人绑定不一致。 |
| 502 | FABRIC_IDENTITY_ATTRIBUTES_HISTORY_FAILED | 历史数据库不可用、链码未升级、节点或通道故障、查询超时、历史读取或交易核对失败，或底层响应无法解析；不能当成没有历史。 |
| 502 | INVALID_FABRIC_RESPONSE | 历史记录字段、用户编号、属性哈希、时间顺序或交易编号异常；不返回部分记录。 |
| 502 | FABRIC_IDENTITY_BINDING_QUERY_FAILED | 查询操作人链上绑定时 Fabric 不可用；不执行目标历史查询。 |

<a id="dacf-14"></a>

## DACF-14 属性私钥签发历史查询

### 14.1 用途和前置条件

`POST BASE_URL/api/v1/attribute-keys/history`，JSON。

**什么时候调用：**审计用户历次属性私钥申请成功后，哪些通行证已上链、对应什么属性登记依据，以及当前通行证是哪一版。

**调用前准备：**管理系统已完成操作人对此查询的权限校验。请求中的 `userId` 和 `didPrivateKey` 属于操作人，`targetUserId` 是待审计用户；操作人的 DID 必须与其 ACTIVE 链上绑定一致。

**成功后做什么：**按通行证版本从小到大展示全部成功登记记录；

### 14.2 输入参数

| 参数 | 类型 | 必填 | 作用及约束 |
| --- | --- | --- | --- |
| userId | string | 是 | 发起查询的操作人编号 |
| didPrivateKey | string | 是 | 操作人 userId 对应的 DID 私钥，用于核验操作人身份 |
| targetUserId | string | 是 | 待审计的目标用户编号 |

### 14.3 请求示例

~~~http
POST /api/v1/attribute-keys/history
Content-Type: application/json
~~~

~~~json
{
  "userId": "operator_001",
  "didPrivateKey": "<操作人DID私钥>",
  "targetUserId": "USER_001"
}
~~~

### 14.4 内部步骤

1. 校验操作人和目标用户编号及请求字段，并从 didPrivateKey 解析操作人 DID。
2. 核验操作人有 ACTIVE 链上绑定且 DID 一致。
3. 使用服务端已有 Fabric 查询身份，调用链码 `GetAttributeKeyHistory(targetUserId)`。
4. 按目标用户编号读取链上签发审计记录，按版本升序返回，并核对版本完整性及当前通行证。
5. 将每条记录的版本与当前版本比较，生成 `isCurrent`。
6. 返回全部记录；没有历史时返回空数组，读取或校验失败时返回错误，不返回部分结果。

### 14.5 链上读取字段

读取 `ATTRIBUTE_KEY_HISTORY::<userId>::<20位补零版本号>` 下的审计记录，并读取对应身份的当前通行证。

| 链上字段 | 类型 | 说明 |
| --- | --- | --- |
| userId | string | 目标业务用户编号，对应请求 targetUserId。 |
| identityId | string | 通行证所属 Fabric 身份 |
| operation | string | 签发请求中的 ISSUE、UPDATE 或 REVOKE。 |
| version | integer | 通行证版本，从 1 开始递增。 |
| passportHash | string | `access_pass` 的 SHA-256 哈希，小写十六进制。 |
| attributeHashes | string[] | 本次签发依据的完整属性哈希集合，按字典序排列。 |
| attributeRegistrationTxId | string | 本次签发依据的属性登记交易编号。 |
| updatedAt | string | 通行证登记交易时间，响应映射为 issuedAt。 |
| txId | string | 通行证登记交易编号。 |

### 14.6 输出参数

HTTP 200，沿用 `code`、`message`、`data` 响应结构。

| 字段（位于响应外层 data 内） | 类型 | 作用及后续用途 |
| --- | --- | --- |
| userId | string | 本次查询的目标用户编号。 |
| records | object[] | 历次成功上链的签发记录，按 version 升序；无记录时为 []。 |
| records[].operation | string | 操作类型：ISSUE、UPDATE 或 REVOKE。 |
| records[].version | integer | 通行证版本。 |
| records[].passportHash | string | 通行证哈希。 |
| records[].attributeHashes | string[] | 本次签发依据的完整属性哈希集合。 |
| records[].attributeRegistrationTxId | string | 属性登记交易编号 |
| records[].issuedAt | string | 通行证上链登记时间 |
| records[].txId | string | 本次通行证登记的交易编号 |
| records[].isCurrent | boolean | 是否为当前最新通行证版本；有记录时仅最后一条为 true。 |

### 14.7 响应示例

~~~json
{
  "code": 0,
  "message": "success",
  "data": {
    "userId": "USER_001",
    "records": [
      {
        "operation": "ISSUE",
        "version": 1,
        "passportHash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "attributeHashes": ["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"],
        "attributeRegistrationTxId": "1111111111111111111111111111111111111111111111111111111111111111",
        "issuedAt": "2026-11-18T06:00:00Z",
        "txId": "2222222222222222222222222222222222222222222222222222222222222222",
        "isCurrent": false
      },
      {
        "operation": "UPDATE",
        "version": 2,
        "passportHash": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        "attributeHashes": ["dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"],
        "attributeRegistrationTxId": "3333333333333333333333333333333333333333333333333333333333333333",
        "issuedAt": "2026-11-18T06:05:00Z",
        "txId": "4444444444444444444444444444444444444444444444444444444444444444",
        "isCurrent": true
      }
    ]
  }
}
~~~

没有签发历史时仍返回 HTTP 200：

~~~json
{
  "code": 0,
  "message": "success",
  "data": {
    "userId": "USER_001",
    "records": []
  }
}
~~~

### 14.8 HTTP 状态码介绍

| HTTP | code | 含义及处理 |
| --- | --- | --- |
| 200 | 0 | 查询成功；没有历史时 records 为 []。 |
| 400 | INVALID_REQUEST | 操作人或目标用户编号缺失、类型或格式无效，或包含额外字段。 |
| 401 | DID_PRIVATE_KEY_INVALID | 操作人 DID 私钥编码无效。 |
| 403 | FABRIC_IDENTITY_NOT_BOUND / FABRIC_IDENTITY_INACTIVE / DID_BINDING_MISMATCH | 操作人没有 ACTIVE 绑定，或请求的 DID 私钥与操作人绑定不一致。 |
| 502 | FABRIC_ATTRIBUTE_KEY_HISTORY_FAILED | 节点或通道故障、链码未升级、查询超时、记录不完整或当前通行证核对失败，或底层响应无法解析；不能当成没有历史。 |
| 502 | INVALID_FABRIC_RESPONSE | 返回字段、用户编号、版本顺序、当前版本标记、哈希、时间或交易编号异常；不返回部分记录。 |
| 502 | FABRIC_IDENTITY_BINDING_QUERY_FAILED | 查询操作人链上绑定时 Fabric 不可用；不执行目标历史查询。 |


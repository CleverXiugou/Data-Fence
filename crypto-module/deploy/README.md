# DACF 服务部署说明

接口调用说明、前端接入流程和错误处理见 [api.md](../api.md)。当前服务暴露六个核心算法接口、两个密钥生命周期接口及 Genca；不再提供 /health、/docs 或 /openapi.json。

算法和生产 HTTP 服务均由 `DACF.py` 提供，ASGI 入口是 `DACF:app`。`development/demo_server:app` 仅用于本地可视化联调，不应安装到生产。

## 部署前准备

目标机器需要已有可运行的 Charm 环境。在该环境中安装项目的 `requirements-api.txt`。systemd 模板默认使用 `/opt/dacf-api/.venv/bin/python`；如果 Charm 只能通过 Conda 提供，请将 `ExecStart` 改为目标环境的 Python 路径。

| 文件 | 用途 | 部署前必须修改/核对 |
| --- | --- | --- |
| `dacf-api.service` | systemd 常驻服务 | User、Group、WorkingDirectory、ExecStart 的 Python 路径 |

环境文件和 Nginx 配置是目标服务器上的运行配置，不需要放进仓库；下面的部署步骤给出必须配置的内容。

配置变量：DACF_DATA_DIR 指向持久化目录；DACF_MAX_BYTES 默认 10485760；DACF_CORS_ORIGINS 是逗号分隔的可信前端 origin，例如 https://frontend.example.com，不含路径。

Genca 通过 `POST /v1/algorithm/genca` 的 `init` 动作接收 AA 名单和 100–500ms 选举超时配置，无需 `DACF_CA_*` 环境变量。模拟状态保存到 `meta.ca_simulation`；服务运行期间由后台定时任务按单调时钟自动选举和发送模拟心跳。重启后恢复已保存状态并重新安排截止时间，不计入停机时长。`advance` 仅作为手动测试和兼容入口保留。新状态库先选举 CA，再调用 API-02 实例化、API-03 首次生成 `gp`、每个 AA 分别调用 API-04；此后才能正常生成密钥和加解密。它是单服务内的选举模拟，不是独立服务节点间的 Raft 集群；同一状态目录仍要求单 worker。已有 `gp` 与密钥在升级时保留，完整请求见 [api.md](../api.md)。

## 首次安装

以下命令由目标服务器管理员执行。执行前检查目标文件是否已存在，避免覆盖已有环境配置和秘密。

```bash
sudoedit /etc/dacf-api.env
sudo chmod 600 /etc/dacf-api.env
sudo install -m 644 deploy/dacf-api.service /etc/systemd/system/dacf-api.service
sudo systemctl daemon-reload
sudo systemctl enable --now dacf-api
sudo systemctl status dacf-api
sudo journalctl -u dacf-api -n 100
```

`/etc/dacf-api.env` 包含以下配置；无需任何接口令牌：

```dotenv
DACF_DATA_DIR=/var/lib/dacf-api
DACF_MAX_BYTES=10485760
DACF_CORS_ORIGINS=https://frontend.example.com
```

部署前创建 `dacf` 服务账号和 `/var/lib/dacf-api`，并把代码目录及状态目录的所有权交给该账号；不要让服务以 root 运行。将仓库部署到 `/opt/dacf-api`，或同步修改 unit 中的路径。

服务使用非 root 账号，默认只监听 127.0.0.1:8000，对外通过 HTTPS 代理访问。将下面的 location 配置放入已有的 HTTPS server 块，然后先执行 `sudo nginx -t`，通过后再 reload。TLS 证书、域名解析和防火墙配置不在本项目范围内。

所有九个接口均不验证 Authorization。接口七要求调用方提交自己的完整私钥和链上密文四项，业务后台必须控制接口访问及私钥的安全交付。下面示例只允许本机访问；后台在其他机器时添加实际可信地址。外部浏览器通过业务后台访问，或在受控联调网络中直连。CORS 只控制浏览器跨域，不能替代访问权限控制。

```nginx
location / {
    allow 127.0.0.1;
    allow ::1;
    # 按部署拓扑添加可信业务后台地址，例如 allow 10.0.0.10;
    deny all;
    client_max_body_size 21m;
    proxy_pass http://127.0.0.1:8000;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_connect_timeout 5s;
    proxy_read_timeout 300s;
    proxy_send_timeout 300s;
    proxy_request_buffering on;
}
```

保存 Nginx 配置后执行：

```bash
sudo nginx -t
sudo systemctl reload nginx
```

## 已有服务升级

升级时保留原状态目录，先配置所有接口的业务网关/内网访问范围。客户端移除 context_id 和 Authorization，不再读取 access_token/token_type；删除所有请求中的 gp 字段（包括 null），改由服务端自动加载；API-03 仍返回 gp 供查看。1.11.0 起，API-02、API-03 只接受空请求体，省略 body/data，不再提交 `{}`，否则返回 422；API-01 和 API-04～09 仍提交业务 JSON。API-09 与 API-08 一样提交 `gid、attributes、time`，不再接收只有撤销目标的旧请求；两者均直接重新签发，返回 `user_key、updated`，不查询或保存用户记录；`updated` 仅表示签发成功。API-05 返回 `user_key`，同一 gid 可重复签发；API-06 返回 `hybrid_ct`。新版不再返回 `user_key_id` 或 `ciphertext_id`。`DACF_ADMIN_TOKEN` 可删除，新版不读取它。先完成下段的旧数据备份、对象保存和地址转换，再更新代码，执行 `sudo systemctl daemon-reload` 和 `sudo systemctl restart dacf-api`。

1.10.0 不再创建、读取或写入 `users`、`ciphertexts`；首次启动会自动删除旧库中的这两张表。**升级启动前，先停止旧服务并备份状态目录，再将仍需使用的完整 user_key 安全交付用户，把 key_ct、key_ct_hash、data_ct_addr、data_ct_hash 保存到业务系统或区块链。不能只保存旧编号。** 接口七继续提交 `{user_key, hybrid_ct}`，hybrid_ct 只含上述四项。旧 `api://ciphertexts/<编号>` 地址现在返回 422：须在升级前从旧 ciphertexts 记录取得实际 SM4 地址，并将客户端/链上元数据中的地址改为 `db://sm4_ciphertexts/<编号>`，无需重新加密。仅持有旧编号且没有完整对象时，须先从旧库导出。API-06 输入不变。

已有 gp、机构公钥/主私钥及 SM4 密文从原数据库保留并加载，不重新生成 gp。旧 users/ciphertexts 记录删除后不能再从服务端取回；所需对象必须已由用户/业务层保存。更早版本遗留的 context_id 元数据和 tokens 表不再读取，本次也不对它们做清理。更新/撤销后用户自行替换保存的私钥，已导出的旧私钥不会自动失效。

原有 /health 探针需停用或调整。新状态库首次运行需先选出 CA，再发送空请求体执行实例化和参数生成：

```bash
curl --fail-with-body -X POST http://127.0.0.1:8000/v1/algorithm/genca -H 'Content-Type: application/json' -d '{"action":"init","authorities":["AA1","AA2","AA3"]}'
curl --fail-with-body -X POST http://127.0.0.1:8000/v1/algorithm/genca -H 'Content-Type: application/json' -d '{"action":"status"}'
curl --fail-with-body -X POST http://127.0.0.1:8000/v1/algorithm/instance
curl --fail-with-body -X POST http://127.0.0.1:8000/v1/algorithm/global-setup
curl --fail-with-body -X POST http://127.0.0.1:8000/v1/algorithm/auth-setup -H 'Content-Type: application/json' -d '{"name":"AA1"}'
curl --fail-with-body -X POST http://127.0.0.1:8000/v1/algorithm/auth-setup -H 'Content-Type: application/json' -d '{"name":"AA2"}'
curl --fail-with-body -X POST http://127.0.0.1:8000/v1/algorithm/auth-setup -H 'Content-Type: application/json' -d '{"name":"AA3"}'
```

API-01 初始化后等待至少一个随机选举超时，再查询 `status`，响应应含非空 `CA`；若未当选，继续查询，后台任务会自动重试。API-02/03 返回 200，API-04 返回 201。API-02/03 不要添加 `-d '{}'`。重复 `init` 或重复创建机构会返回 409。旧请求继续携带 `gp` 或 `context_id` 会返回 422。部署验收可在独立临时数据库中运行：

```bash
python -B -m unittest -v development.test_algorithm_api development.test_http_api development.test_database_storage development.test_plaintext_inputs development.test_dacf_errors
```

本次 1.11.0 验证结果见 [部署验证记录](../development/部署验证记录.md)；测试使用临时目录，覆盖空请求体契约与分块传输、八接口正常和错误调用、新库无 users/ciphertexts 表、升级删表且保留 gp/机构/SM4、重复签发与未知 gid 重签发、完整对象解密、真实 Uvicorn 八接口及停服重启。目标服务器仍需验证 Python/Charm 依赖、systemd 用户权限和代理规则。

## SQLite 默认行为

HTTP 服务使用 `DACF_DATA_DIR/api.sqlite3`：目录或库不存在时自动创建，存在时加载已有全局参数、机构密钥及 SM4 密文，并清理旧 users/ciphertexts 表；需保证目录持久化且服务账号可写。未设置 `DACF_DATA_DIR` 时使用工作目录下的 `api_data/`，生产建议明确配置绝对路径。

直接调用 Python `uploaddata(sm4_ct, db_path=None)` 时，配置优先级为显式 `db_path` → 非空 `CIPHERTEXT_DATABASE_URL` → 当前工作目录的 `sm4_ciphertexts.db`。默认库存在则复用，不存在则自动创建文件和表；不会扫描或选择其他 SQLite 文件。API 已显式传入自身状态库，因此不受这个默认存储地址影响。

## 状态保护与限制

- 必须 `--workers 1`，同一状态目录不能运行多个进程；每个服务实例持有自己的群上下文，服务内 Charm 运算通过锁串行执行。不要在运行中的服务进程另起不受服务锁保护的算法线程。
- 服务目录中的 api.sqlite3 保存全局参数、机构公钥/主私钥和 SM4 数据密文，不保存用户私钥或混合密文元数据。SQLite 可自动创建用于 SM4 自增编号的 sqlite_sequence 系统表。数据库未接入 KMS/HSM，磁盘和备份必须按敏感资料保护。
- 建议维护窗口停服后整体备份状态目录。恢复后验证历史密文；不要仅备份密文而遗漏参数和密钥。
- API 状态库当前只支持 SQLite。DACF.py 的 SQLAlchemy 存储能力不等于此服务已经支持 MySQL/PostgreSQL。
- Nginx 配置限制请求体为 21 MiB、超时为 300 秒，service 限制并发为 16；调整明文上限时同步评估代理限制及内存开销。
- 本版提供无需任何接口令牌的 HTTP 密钥更新和撤销接口；仍未提供自动过期或链上交易接口；接口七可接收外部查询所得的密钥密文元数据，但 SM4 数据须存在于当前配置的状态库。API-09 调用 `KeyRevo`，与 API-08 一样按调整后的完整属性和时间戳重新签发并返回新私钥，由用户替换保存；历史 SM4 密文保留；已导出的旧私钥不会自动失效。
- 算法可预期异常映射为 422/403/409，未知内部故障返回 500；数据库、文件系统和启动配置错误不会被当成成功结果。数据目录不可写或目录锁冲突会使启动失败。HTTP 响应不输出内部堆栈、私钥或连接凭据。
- Python 3.7 和兼容依赖较旧，公网生产部署前需升级并完成密码参数、依赖及服务安全审查。

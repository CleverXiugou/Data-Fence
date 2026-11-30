# DACF

密码算法主文件为 `DACF.py`，核心类名为 `DACF`；可信逻辑属性权威选举模拟算法 `Genca` 位于 `ca_governance.py`。`development/test.py` 仅为旧调用的兼容入口，不再保存独立算法实现。

```python
from charm.toolbox.pairinggroup import PairingGroup
from DACF import DACF

group = PairingGroup('MNT224')
scheme = DACF(group)
gp = scheme.GlobalSetup()
```

主流程演示：`conda activate charm` 后执行 `python DACF.py`。生产 HTTP 服务和算法都由 `DACF.py` 提供，使用 `python -m uvicorn DACF:app --host 127.0.0.1 --port 8000 --workers 1` 启动；启动前按部署文档配置持久化状态目录和全部接口的访问范围。

策略支持小写 `and`、`or` 和括号组合。混合解密会验证候选密钥，在 OR 分支的属性值不匹配时尝试其他分支；示例和复杂度限制见 [api.md](api.md)。

完整接口规范和前端接入说明见 [api.md](api.md)。运行全部回归测试：`python -B -m unittest -v development.test_ca_governance development.test_genca development.test_algorithm_api development.test_http_api development.test_database_storage development.test_plaintext_inputs development.test_dacf_errors`。测试采用临时数据库，覆盖原八个接口、新增的 Genca、异常抛出、更新/撤销及类型恢复；原版验证记录见 [部署验证记录](development/部署验证记录.md)。

HTTP 接口协议文档记录原有六个算法接口、两个密钥生命周期接口及新增的 Genca 选举模拟接口；HTTP 实现、参数校验和部署入口均在 `DACF.py`。服务器部署步骤见 [deploy/README.md](deploy/README.md)。

1.11.0 起，API-02 实例化和 API-03 全局参数只接受空请求体（零字节），不兼容 `{}`、`null` 或空白字符；客户端省略 body/data，无需设置 Content-Type。其余六个接口仍须提交包含业务参数的 JSON 对象。

HTTP 请求和响应均已移除 `context_id`。九个接口全部无需令牌且不验证 Authorization，也不返回访问令牌。新状态库先经 API-01 Genca 选举 CA，再调用 API-02 实例化、API-03 由当前 CA 首次生成并保存 `gp`；之后各 AA 分别调用 API-04。已有数据库的 `gp` 原样恢复。所有 HTTP 请求均不接收 `gp`；API-03 后续调用只返回已保存参数。解密接收用户保存的完整 `user_key` 和链上取得的四项 `hybrid_ct`，不接收两个记录编号或 `DO_id`；服务端内部提供 `gp`，业务网关/内网负责调用权限。接口六返回 `db://sm4_ciphertexts/<编号>`，接口七从配置的状态库读取 SM4 密文。生产状态保存于 `DACF_DATA_DIR/api.sqlite3`，库不存在时自动创建。新版不创建或保存 `users`、`ciphertexts` 表：仅持久化全局参数、机构公钥/主私钥及 SM4 数据密文。用户自行保存完整私钥，业务系统或区块链保存混合密文四项。

算法校验失败会抛出异常，不再跳过缺失机构、返回不完整私钥或在属性不足时返回占位群元素。HTTP 将参数错误、无权解密、完整性错误分别返回 422、403、409；未知内部错误返回 500，不泄露异常堆栈。`KeyRevo` 按输入属性重新签发；接口九与接口八一样提交 `gid、attributes、time`，调用对应算法重新签发，返回 `user_key、updated`，不保存用户记录、不检查用户是否已登记；API-05 仅返回 `user_key`，API-06 仅返回 `hybrid_ct`，不再返回两个记录编号。已导出的旧私钥不会自动失效。升级首次启动会删除旧 `users`、`ciphertexts` 表；启动前须保存所需的完整私钥和混合密文元数据，并将旧 `api://` 定位符替换为原记录里的实际 `db://` 地址，详见部署文档。

`DACF.py` 使用 SQLAlchemy 统一密文存储操作，可配置 SQLite、MySQL、PostgreSQL 等关系型数据库。MongoDB 等非关系型数据库不适用此接口；其他 SQLAlchemy 方言还需安装对应驱动并进行集成验证。

在已有 Charm-Crypto 的 `charm` 环境中安装依赖：

```bash
conda activate charm
python -m pip install -r requirements-api.txt
```

数据库配置可以通过 `db_path` 参数或环境变量 `CIPHERTEXT_DATABASE_URL` 传入。显式参数优先；两者均未配置或环境变量为空时使用当前工作目录的 `sm4_ciphertexts.db`：已有文件直接复用，不存在则自动创建 SQLite 文件及表。默认只检查这个固定文件名，自定义库需显式配置；无效配置或连接失败会报错。

| 数据库 | 配置示例 | 额外驱动 |
| --- | --- | --- |
| SQLite | `sm4_ciphertexts.db` 或 `sqlite:////absolute/path/data.db` | Python 内置 |
| MySQL | `mysql+pymysql://user:password@localhost:3306/dacf?charset=utf8mb4` | `pip install pymysql` |
| PostgreSQL | `postgresql+psycopg2://user:password@localhost:5432/dacf` | `pip install psycopg2-binary` |

MySQL/PostgreSQL 的数据库须预先创建；程序自动创建表。连接 URL 中账号、密码的特殊字符需进行 URL 编码。SQLite 使用持久化文件，不支持内存数据库。

```python
from DACF import uploaddata, downloaddata

database = 'sqlite:///ciphertexts.db'  # 可替换为上述 MySQL/PostgreSQL URL
address, ct_hash = uploaddata(sm4_ct, db_path=database)
recovered = downloaddata(address, db_path=database)
```

新地址统一为 `db://sm4_ciphertexts/记录编号`，不包含数据库账号密码；它只在选定数据库内定位记录，因此上传和下载必须使用相同配置。`HybridEncrypt` 和 `HybridDecrypt` 同样接受 `db_path`，使用自定义数据库时两端都需传入，或统一使用环境变量。旧的 `sqlite:///绝对路径#sm4_ciphertexts/编号` 地址仍可读取，已有 SQLite 表和缺少 `data_id` 字段的早期表均保留兼容处理。

运行主流程或隔离测试：

```bash
python DACF.py
python -B -m unittest -v development.test_database_storage
```

本地最小演示：

```bash
conda activate charm
python -m development.demo
```

`development/demo.py` 会在临时目录中创建全局参数、属性机构和用户私钥，使用
`(ROLE:STUDENT@UT and DEGREE:PHD@UT)` 策略加密一段文本，再通过
`HybridDecrypt` 解密回来。演示使用临时 SQLite 数据库，程序结束后自动删除，
不会修改开发目录中的历史 `sm4_ciphertexts.db`。

## HTTP 可视化演示

工作区提供一个基于现有 `/v1/algorithm/...` 路径的本地演示服务和浏览器页面：

```bash
conda activate charm
python -m uvicorn development.demo_server:app --host 127.0.0.1 --port 8000 --workers 1 --limit-concurrency 16 --timeout-keep-alive 5
```

然后打开 <http://127.0.0.1:8000/demo/>。页面按 Genca 选举 CA → 实例化 → CA 全局初始化 → 各 AA 分别初始化 → 用户密钥生成 → 加密 → 解密的顺序操作，选举和心跳由真实时间自动推进，可模拟故障和恢复，并一键验证换届后旧密文仍可解密。页面还提供密钥更新、密钥撤销、
混合加密和混合解密操作；支持点击选择文件或直接拖动文件到上传区域，
文件会作为二进制明文提交。页面支持完整密钥和四项密文的 JSON 导入导出、AND/OR 策略、不同用户解密，以及一键执行 22 个正确性和错误场景验证。演示服务复用 `DACF.py` 的完整正式 HTTP 实现。文件解密成功后可以下载恢复文件。

页面只在内存中暂存用户密钥和混合密文元数据，用户主动点击时才导出 JSON；混合解密区直接显示两个输入框，须自行粘贴或导入对象，生成结果不会自动填入。刷新、离开页面或点击清除按钮后清空这些对象，服务端不保存用户密钥或完整 `hybrid_ct`。演示服务默认使用临时数据库保存全局参数、机构和 SM4 数据密文，停止后删除；可指定独立 `DACF_DATA_DIR` 验证服务重启恢复。也可单独托管静态页面，在服务地址中填写实际生产 API。启动、跨域配置和操作步骤见 [前端演示说明](development/web_demo/README.md)。

隔离测试使用临时 SQLite 数据库，覆盖密文往返、重复上传、冲突、旧表迁移、旧地址读取以及完整混合加解密。MySQL/PostgreSQL 包含 SQL 方言编译检查，真实服务器连接仍需在目标环境验证。

## 明文输入类型

### 密钥密文与哈希分离

`Encrypt` 返回二元组 `(ct, key_ct_hash)`，哈希不再存放在密文字典中：

```python
key_ct, key_ct_hash = scheme.Encrypt(gp, pks, key_material, policy_str)
assert scheme.hashKeyCiphertext(key_ct) == key_ct_hash
recovered_key_material = scheme.Decrypt(gp, user_key, key_ct)
```

底层 `Decrypt` 的三个参数调用按属性名选择首个分支；隐藏属性值需要密钥确认时，可传入可选的 `key_check(candidate)`。加解密实际数据建议使用 `HybridEncrypt/HybridDecrypt`，后者自动通过 SM4 认证标签完成 OR 分支选择。

`HybridEncrypt` 返回的 `key_ct` 与 `key_ct_hash` 为同级字段，其他字段为 `DO_id`、`data_ct`、`data_ct_addr`、`data_ct_hash`。`HybridDecrypt` 从外层读取 `key_ct_hash`，校验通过后再下载并解密；哈希缺失或不匹配会抛出 `ValueError`。直接调用 `Decrypt` 时，仍由调用方先验证哈希。`hashKeyCiphertext` 对整个密文字典计算 SHA-256，不排除任何字段，也不修改输入。

旧调用方需要改为解包两个返回值，旧的 `key_ct['KeyCiphertextHash']` 读取方式不再适用。`Encrypt` 缺少所需机构公钥时抛出 `ValueError`，不再返回 `None`。

### 类型转换与恢复

`sm4_encrypt` 和 `HybridEncrypt` 会将原始类型、文件名（如有）与内容一起封装并加密。`sm4_decrypt` 和 `HybridDecrypt` 自动恢复类型；独立工具 `plaintext_to_bytes` 仅负责读取/转换字节，不携带元数据。

| 输入类型 | 加密处理 | 解密结果 |
| --- | --- | --- |
| `str` | UTF-8 编码，始终视为文本 | 原始 `str`，无需手动 `decode` |
| `bytes` | 保存二进制内容 | `bytes` |
| `bytearray` | 保存二进制内容与类型 | `bytearray` |
| `memoryview` | 支持一维 `B` 格式的字节视图，保留只读标志 | 新的 `memoryview`，不与原始底层缓冲区共享内存 |
| `pathlib.Path` / `os.PathLike` | 以 `rb` 模式读取内容、保存文件名 | 自动按原名保存文件，返回 `Path` |
| 有文件名的文件对象，如 `open(..., 'rb')` | 从当前位置读取至末尾，不关闭源对象 | 保存读取到的内容，返回恢复文件的 `Path` |
| `BytesIO` / `StringIO`（无文件名） | 从当前位置读取至末尾 | 同类内存流，游标位于恢复内容的开头 |
| 其他无文件名的可读对象 | 从当前位置读取至末尾 | 根据 `read()` 结果还原为 `bytes` 或 `str` |

图片、文档、音频和视频通过文件路径或二进制文件对象传入，无需媒体解码或手动 `encode`。例如：

```python
from pathlib import Path
from DACF import HybridEncrypt, HybridDecrypt

plaintext = Path('video.mp4')  # 也可使用 Path('image.png')、Path('audio.wav') 等
hybrid_ct = HybridEncrypt(
    groupObj, scheme, gp, pks, 'OWNER_001', plaintext, policy_str,
    db_path=database_url,
)
recovered = HybridDecrypt(
    groupObj, scheme, gp, user_key, hybrid_ct, db_path=database_url,
    output_dir='restored',
)
print(recovered)  # Path，指向 restored/video.mp4；文件已自动保存
```

文本示例：

```python
from DACF import sm4_encrypt, sm4_decrypt

encrypted = sm4_encrypt(sm4_key, '你好')
recovered = sm4_decrypt(sm4_key, encrypted)
assert isinstance(recovered, str)
assert recovered == '你好'
```

`output_dir` 同时适用于 `sm4_decrypt` 和 `HybridDecrypt`，默认是当前工作目录的 `decrypted_files`；非文件输入不创建目录。仅恢复文件名（含扩展名）与内容，不恢复原绝对路径、文件权限或打开的文件句柄。同名目标已存在（包括符号链接）时抛出 `FileExistsError`，调用方可以选择另一个输出目录。文件名禁止路径穿越。

通过 `Path` 或 `rb` 读取可完整保留原始文件字节。有文件名的文本流按其原编码保存已经读取的文本，但文本模式本身可能转换换行；需要文件逐字节一致时应传 `Path` 或二进制流。流只加密当前游标之后的内容。原本只传入 `bytes` 而没有文件名的信息，解密仍为 `bytes`，无法推断原文件名。

新格式的类型/文件名元数据包含在 SM4 密文中，先校验 HMAC-SHA256（覆盖 IV、格式头及加密内容）再解析或写文件。错误密钥或认证失败会抛出 `ValueError`。存储表结构不变，`ciphertext` 字段现在包含格式头、CBC 密文及认证标签。已有无元数据的旧 CBC 密文仍可解密为 `bytes`，但无法追溯原始类型或文件名，也不具备新格式的 HMAC 校验能力。

字典、列表、数字、PIL 图片对象等没有统一的无损字节表示，不会自动转换为字符串；请先自行序列化（如 JSON 编码或将图片保存到 `BytesIO`）再传入。不支持的输入类型会抛出 `TypeError`。当前按全量内存读取和加密，尚未提供大文件分块或流式加密能力。

```bash
python -B -m unittest -v development.test_database_storage development.test_plaintext_inputs
```

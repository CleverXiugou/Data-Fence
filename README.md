# Data-Fence

Data-Fence 是一个基于 DACF 和 Hyperledger Fabric 的数据加密与访问审计系统。它将用户身份绑定、属性私钥签发、文件加密上传和访问查询集成到一套 HTTP API 中。数据拥有者用属性策略指定解密条件，例如 `(ROLE:STUDENT@UT and DEGREE:PHD@UT)`。

## 主要功能

- **身份与属性管理**　将用户编号、DID 和 Fabric 身份绑定，支持登记属性哈希、停用或恢复用户，以及查询链上身份和属性登记历史。
- **属性私钥管理**　根据链上登记的属性签发、更新或撤销重签属性私钥，并自动登记通行证。签发历史可按用户查询。
- **加密上传与授权访问**　使用 DACF 保护 SM4 文件密钥。文件密文保存在服务端 SQLite，Fabric 账本保存上传记录、哈希和解密所需的混合密文元数据。访问时，服务校验身份与通行证，尝试解密，并将访问结果记入账本。

## 仓库结构

| 目录 | 内容 |
| --- | --- |
| [`release/`](release/) | FastAPI 统一入口、密钥和文件业务流程、本地启动脚本。 |
| [`fabric-network/`](fabric-network/) | Fabric 网络配置、Go 链码、Python Fabric 接入层。 |
| [`crypto-module/`](crypto-module/) | DACF 属性加密、SM4 混合加解密，以及单进程内的属性权威选举模拟。 |
| [`deploy/two-server/`](deploy/two-server/) | 双机演示的 Docker Compose 和 systemd 配置模板。 |
| [`docs/`](docs/) | 接口契约、部署手册和算法参数说明。 |

## 本地运行

以下命令从仓库根目录执行。开发环境使用 Ubuntu（支持 WSL 2）、Python 3.12、Git、`curl` 及 Docker Compose v2。运行链码测试另需 Go 1.22 或兼容版本。

### 1. 安装 Python 依赖

```bash
python3 -m venv fabric-network/.venv
fabric-network/.venv/bin/python -m pip install -r release/requirements.txt
```

### 2. 准备 Fabric

准备包含 `bin/` 和 `config/` 的 Fabric Samples 目录。`bin/` 需要有 `peer`、`configtxgen`、`osnadmin`、`cryptogen` 和 `fabric-ca-client`。将本地部署脚本中的 `SAMPLES` 和 `SAMPLES_DIR` 改为该目录的绝对路径。相关脚本为 [setup_fresh_dev.py](release/setup_fresh_dev.py) 和 [bootstrap.sh](fabric-network/scripts/bootstrap.sh)。

将脚本所需的镜像准备到本地 Docker 中。

```bash
docker pull hyperledger/fabric-ca:1.5.21
docker pull hyperledger/fabric-orderer:2.5.16
docker pull hyperledger/fabric-peer:2.5.16
docker pull hyperledger/fabric-ccenv:2.5
docker pull hyperledger/fabric-baseos:2.5
```

### 3. 部署并启动统一 API

首次部署将创建本地 Fabric 网络、通道和链码配置，并预留手动初始化算法的步骤。

```bash
python3 release/setup_fresh_dev.py --manual-init
source release/.state/fresh-dev.env
bash release/start_all.sh
```

API 默认监听 `127.0.0.1:8000`。启动后可打开 [Swagger UI](http://127.0.0.1:8000/docs) 或查看 [OpenAPI JSON](http://127.0.0.1:8000/openapi.json)。

按顺序调用 `POST /v1/algorithm/genca`、`POST /v1/algorithm/instance`、`POST /v1/algorithm/global-setup` 和 `POST /v1/algorithm/auth-setup`。先通过 `genca` 初始化属性权威名单并确认中央权威已选出。`instance` 和 `global-setup` 使用空请求体。完成所需的属性权威初始化后，即可按文档走身份绑定、属性登记、密钥签发和文件加解密流程。[统一 API 说明](docs/DACF接口文档.md#1-接口范围与统一编号)

### 日常启动与重置

- **使用现有数据启动 API**　运行 `source release/.state/fresh-dev.env && bash release/start_all.sh`。
- **后台重启 API**　运行 `python3 release/restart_service.py --background`。
- **从空白测试环境开始**　运行 `bash release/reset_and_start.sh`。脚本会删除本地开发账本和旧开发状态，重新部署 Fabric 并在后台启动 API。随后手动执行算法初始化。

## 测试

```bash
fabric-network/.venv/bin/python -m pip install pytest
fabric-network/.venv/bin/python -m pytest -q release/tests
python3 fabric-network/tests/chaincode/run.py
```

## 文档

- [统一 HTTP 接口文档](docs/DACF接口文档.md)
- [双机演示部署手册](docs/DACF部署文档.md)
- [DACF 算法参数说明](docs/算法说明.md)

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
| [`deploy/single-server/`](deploy/single-server/) | 单机 Docker Compose 部署和一键迁移脚本。 |
| [`deploy/two-server/`](deploy/two-server/) | 双机演示的 Docker Compose 和 systemd 配置模板。 |
| [`docs/`](docs/) | 接口契约、部署手册和算法参数说明。 |

## 本地运行

以下命令从仓库根目录执行。主机需要 Ubuntu（支持 WSL 2）、Docker Engine 及 Docker Compose v2。FastAPI 的 Python、Charm、PBC、Fabric SDK 和管理脚本运行环境都由 Docker 镜像提供。Fabric CLI 管理命令也在工具容器中执行。

### 1. 准备 Docker 镜像

Fabric 管理工具在 `hyperledger/fabric-tools:2.5.16` 和 `hyperledger/fabric-ca:1.5.21` 容器中执行，项目无需安装或挂载 Fabric Samples 目录。将所需 Fabric 镜像准备到 Docker 中。

```bash
docker pull hyperledger/fabric-ca:1.5.21
docker pull hyperledger/fabric-tools:2.5.16
docker pull hyperledger/fabric-orderer:2.5.16
docker pull hyperledger/fabric-peer:2.5.16
docker pull hyperledger/fabric-ccenv:2.5
docker pull hyperledger/fabric-baseos:2.5
```

API 镜像和管理镜像在首次初始化时由 Compose/管理脚本构建。构建过程需要访问 apt、PyPI、Fabric SDK Git 源和 PBC 源码地址。

### 2. 初始化网络并启动整套 Docker 服务

首次部署会创建 Fabric 证书、账本、通道和链码，构建 FastAPI/Charm 镜像，在容器中执行算法初始化，并启动整套 Compose 服务。

```bash
bash deploy/single-server/admin.sh setup
```

API 默认监听 `0.0.0.0:8000`。启动后可打开 [Swagger UI](http://127.0.0.1:8000/docs) 或查看 [OpenAPI JSON](http://127.0.0.1:8000/openapi.json)。需要手动初始化算法时，执行 `bash deploy/single-server/admin.sh setup --manual-init`，API 容器仍会启动并等待初始化请求。

使用 `--manual-init` 后，按顺序调用 `POST /v1/algorithm/genca`、`POST /v1/algorithm/instance`、`POST /v1/algorithm/global-setup` 和 `POST /v1/algorithm/auth-setup`。[统一 API 说明](docs/DACF接口文档.md#1-接口范围与统一编号)

### 日常启动与重置

- **查看服务状态**　运行 `bash deploy/single-server/compose.sh ps`。
- **停止整套服务**　运行 `bash deploy/single-server/compose.sh stop`。
- **重新启动整套服务**　运行 `bash deploy/single-server/compose.sh start`。
- **查看 API 日志**　运行 `bash deploy/single-server/compose.sh logs --tail 100 data_fence_api`。
- **重置开发网络**　运行 `bash deploy/single-server/admin.sh setup --reset`。该操作会重建开发账本和证书。
- **升级链码**　运行 `bash deploy/single-server/admin.sh chaincode-upgrade`。

## 测试

```bash
fabric-network/.venv/bin/python -m pip install pytest
fabric-network/.venv/bin/python -m pytest -q release/tests
python3 fabric-network/tests/chaincode/run.py
```

## 文档

- [统一 HTTP 接口文档](docs/DACF接口文档.md)
- [单服务器部署模板](deploy/single-server/README.md)
- [双机演示部署手册](docs/DACF部署文档.md)
- [DACF 算法参数说明](docs/算法说明.md)

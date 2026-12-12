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
| [`deploy/single-server/`](deploy/single-server/) | 单机 Docker 部署的启动、停止和重置脚本。 |
| [`docs/`](docs/) | 接口契约、部署手册和算法参数说明。 |

## 单机运行

主机需要 Ubuntu（支持 WSL 2）、Docker Engine 和 Docker Compose v2。从仓库根目录执行：

```bash
bash deploy/single-server/start.sh
```

首次启动会准备 Fabric 证书和通道，并启动命名为 `data-fence-*` 的 CA、Peer、Orderer、`data-fence-contract` 链码服务和 FastAPI 容器。Fabric 链码名为 `data-fence-contract`，身份绑定 HTTP API 路径仍为 `/api/v1/identity-bindings`。链码以 Fabric CCAAS 模式运行，所有服务由一个 Compose 项目管理，镜像固定使用 `linux/amd64`。在本机 WSL 使用 Windows 浏览器时，可打开 [Swagger UI](http://127.0.0.1:18010/docs)。在 Linux 服务器上使用 `http://服务器IP:8000/docs`。按 `genca`、`instance`、`global-setup`、`auth-setup` 的顺序手动初始化 DACF。

- `bash deploy/single-server/stop.sh` 停止整套服务并保留数据。
- `bash deploy/single-server/reset.sh` 停止整套服务并删除账本、钱包、证书及 DACF 数据。随后手动执行 `start.sh`，再重新初始化 DACF。

本地混合开发可为这三个脚本加上 `--hybrid`。API 直接运行在 WSL 的 Python 虚拟环境里，Fabric 仍由 Docker 运行。

[单机部署与手动初始化说明](deploy/single-server/README.md)

## 测试

```bash
fabric-network/.venv/bin/python -m pip install pytest
fabric-network/.venv/bin/python -m pytest -q release/tests
python3 fabric-network/tests/chaincode/run.py
```

## 文档

- [统一 HTTP 接口文档](docs/DACF接口文档.md)
- [单服务器部署模板](deploy/single-server/README.md)
- [DACF 算法参数说明](docs/算法说明.md)

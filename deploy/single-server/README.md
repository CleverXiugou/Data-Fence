# Data-Fence 单机部署

在 Ubuntu 或 WSL 2 上安装 Docker Engine 和 Docker Compose v2，并确保当前用户可以访问 Docker。首次部署会下载 linux/amd64 的 Fabric 镜像，并用 `data-fence-` 前缀标记。全 Docker 模式还会构建 `data-fence-admin:amd64` 和 `data-fence-api:amd64`。

从仓库根目录执行以下任意一个脚本。

| 命令 | 行为 |
| --- | --- |
| `bash deploy/single-server/start.sh` | 启动 Data-Fence API、Fabric CA、Peer 和 Orderer。首次部署或重置后创建 Fabric 证书和通道并部署链码。已有部署使用原来的数据。 |
| `bash deploy/single-server/stop.sh` | 停止整套服务，保留账本、钱包和 DACF 数据。 |
| `bash deploy/single-server/reset.sh` | 停止整套服务，删除 Fabric 账本卷、证书、通道、身份钱包和 `release/.state` 中的 DACF 数据及旧初始化归档。服务保持关闭，之后手动执行 `start.sh`。 |

Fabric 容器分别命名为 `data-fence-ca-org1`、`data-fence-orderer`、`data-fence-peer0-org1` 和 `data-fence-contract`。Peer、Orderer、CA、`data-fence-contract` 链码服务和 API 都由 `data-fence` Compose 项目管理，并固定使用 `linux/amd64` 镜像。Fabric 链码名为 `data-fence-contract`，应用的身份绑定 HTTP API 路径仍为 `/api/v1/identity-bindings`。链码服务使用 Fabric CCAAS 模式，由 Compose 直接启停和查看。修改链码实现后，递增 `deploy/single-server/lifecycle.py` 中的 `CHAINCODE_VERSION`，再运行 `start.sh` 或 `fabric-network/scripts/deploy_chaincode.sh` 完成链码升级。

## 本地混合运行

混合模式把 FastAPI 跑在 WSL 的 Python 虚拟环境里，Fabric CA、Peer 和 Orderer 跑在 Docker 里。虚拟环境需要装好 PBC 依赖和 `release/requirements.txt`，并能导入 Charm。在 WSL 的仓库根目录运行：

```bash
bash deploy/single-server/start.sh --hybrid
bash deploy/single-server/stop.sh --hybrid
bash deploy/single-server/reset.sh --hybrid
```

脚本使用当前激活的虚拟环境，也会按 `.venv`、`fabric-network/.venv`、`release/.venv` 的顺序查找。API 监听 `127.0.0.1:8000`，日志写入 `release/.state/local-api.log`。

同一检出目录的两种模式共用账本、钱包和 DACF 数据。切换模式前先用当前模式的 `stop.sh`。默认模式为全 Docker，也可显式传入 `--docker`。混合模式重置后同样保持关停，下一次启动后需要手动初始化 DACF。

## 首次启动或重置后的手动初始化

打开 Swagger UI（`http://<服务器IP>:8000/docs`），依次执行以下操作。

本机 WSL 中的 Windows 浏览器使用 `http://127.0.0.1:18010/docs`。

1. 调用 `POST /v1/algorithm/genca`，提交 `{"action":"init","authorities":["UT","UT_BACKUP"]}`。机构名按实际使用的属性后缀填写。再提交 `{"action":"status"}` 查看选举结果，直到响应中的 `CA` 有值。
2. 调用 `POST /v1/algorithm/instance`，请求体留空。
3. 调用 `POST /v1/algorithm/global-setup`，请求体留空。
4. 为每个属性机构调用一次 `POST /v1/algorithm/auth-setup`，例如提交 `{"name":"UT"}`。
5. 按业务需要重新登记身份和属性，签发属性私钥并登记通行证。

正常停止后再次启动时，可继续使用已经初始化的算法状态。[统一接口文档](../../docs/DACF接口文档.md)

## 检查运行状态

```bash
docker ps --filter label=com.docker.compose.project=data-fence
curl -fsS http://127.0.0.1:8000/health
docker logs --tail 100 data-fence-api
```

混合模式查看 API 日志时，执行 `tail -n 100 release/.state/local-api.log`。

# DACF 双机演示部署与搬迁手册

## 一、当前部署

双机部署模板位于仓库根目录的 [deploy/two-server](../deploy/two-server)。A 使用其中的 systemd 覆盖配置。B 使用 `docker-compose.peer-b.yaml` 作为 `/home/ubuntu/dacf-peer/docker-compose.yaml`，Compose 从该部署目录解析证书、通道区块和链码的相对挂载路径。

| 网络方向 | TCP 端口 | 用途 |
| --- | --- | --- |
| 调用方 → A | 8000 | HTTP API |
| A → B | 17051 | API 连接 Peer |
| B → A | 7050 | Peer 连接 Orderer |

## 二、新环境首次启动和配置

### 1. 连接网络并记录 IP

将 A、B 接入新环境并开机。分别在各自服务器的终端执行：

```bash
hostname -I
```

确认现场使用的 IPv4 地址。如果输出多个地址，请由现场网络管理员确认应使用哪一个。下面把它们记为：

```text
A_IP = A 的新 IP
B_IP = B 的新 IP
```

在现场电脑上可分别通过 SSH 登录：

```bash
ssh ubuntu@<A_IP>
ssh ubuntu@<B_IP>
```

也可以直接使用服务器控制台操作。

### 2. 在 A 修改配置

编辑 Fabric 网络配置：

```bash
sudo nano /opt/dacf/fabric-network/.env
```

找到 `ORDERER_BIND_IP`，将其值改成 A 的新 IP：

```dotenv
ORDERER_BIND_IP=<A_IP>
```

编辑 API 配置：

```bash
sudo nano /opt/dacf/.dacf-release.env
```

确认或修改以下项：

```dotenv
HOST=0.0.0.0
PORT=8000
FABRIC_PEER_URL=<B_IP>:17051
```

编辑 API 启动前的 Peer 等待地址：

```bash
sudo nano /etc/systemd/system/dacf-api.service.d/override.conf
```

将文件中旧的 B IP 替换为新的 B IP，保留原来的 `17051` 端口及其他内容。例如，地址部分应为 `/dev/tcp/<B_IP>/17051`。

每个文件都按 `Ctrl+O`、回车保存，按 `Ctrl+X` 退出。不要改动其他配置。

### 3. 在 B 修改配置

```bash
nano /home/ubuntu/dacf-peer/.env
```

设置以下值：

```dotenv
PEER_BIND_IP=<B_IP>
ORDERER_HOST_IP=<A_IP>
PEER_EXTERNAL_ENDPOINT=peer0.org1.example.com:7051
```

按 `Ctrl+O`、回车保存，再按 `Ctrl+X` 退出。

### 4. 让新配置生效

先在 **A** 执行，重建 Orderer 容器以应用新端口绑定，并重载 API 的 systemd 配置：

```bash
cd /opt/dacf/fabric-network
docker compose -p fabric-mvp up -d --force-recreate --no-deps orderer
sudo systemctl daemon-reload
```

再在 **B** 执行，重建 Peer 容器以应用新监听 IP 和 Orderer 地址：

```bash
cd /home/ubuntu/dacf-peer
docker compose up -d --force-recreate --no-deps peer0_org1
```

随后在 **A** 重启 API：

```bash
sudo systemctl restart dacf-api
```

API 启动前会等待 B 的 `17051` 端口。如果重启失败，先检查 B 上 Peer 和两台机器的网络，再重试；不要反复重建通道。

### 5. 检查服务

在 **A** 检查：

```bash
systemctl is-active docker dacf-fabric dacf-api
docker ps --filter name=fabric-mvp --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'
curl -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8000/openapi.json
```

三个 systemd 服务应显示 `active`；容器列表应包含运行中的 `fabric-mvp-ca-org1` 和 `fabric-mvp-orderer`；最后一条应输出 `200`。

在 **B** 检查：

```bash
cd /home/ubuntu/dacf-peer
docker compose ps
```

`fabric-mvp-peer0-org1` 应为运行状态，且 `17051` 端口绑定到 B 的新 IP。

从调用方电脑访问：

```text
http://<A_IP>:8000/openapi.json
```

能看到接口定义说明 API 可从该电脑访问。Apifox 的 Base URL 设置为：

```text
http://<A_IP>:8000
```

## 三、链上交易验收

在 Apifox 发送：

```http
POST /api/v1/identity-bindings
Content-Type: application/json
```

```json
{"userId":"relocationDemo001"}
```

将 `userId` 换成之前没有使用过的字母、数字或下划线组合。首次请求成功并返回绑定信息，说明身份注册及链上写入流程可用；再次使用相同 ID 应提示已经绑定。测试会向现有链写入一条真实记录。

## 四、普通重启

在 IP 未变化、网络恢复正常的前提下，Docker 和相关服务已配置开机启动策略，若IP地址发生变化，需按照第二章节内容重新配置。

## 五、清空并重建演示数据

需要重新开始演示时，在 A 的交互式 SSH 终端以 `ubuntu` 用户运行：

```bash
/opt/dacf/scripts/reset-demo.sh
```

若旧版重置脚本中断，且 API/Fabric 通道尚未恢复，先在 Windows 中转电脑的部署包目录运行下面命令，只安装恢复所需的离线脚本和工具：

```powershell
powershell -ExecutionPolicy Bypass -File .\deploy.ps1 -AHost 10.10.10.102 -BHost 10.10.10.103 -RecoveryToolsOnly
```

按提示输入 `INSTALL-RECOVERY-TOOLS`。该模式不会升级 API/链码或清理数据。完成后登录 A，再运行上面的 `/opt/dacf/scripts/reset-demo.sh`。重置过程中若再次中断，修复具体报错后在 A 重新运行同一命令；脚本会检测进度标记并从可重复的账本重建步骤重跑，成功时自动清除标记。


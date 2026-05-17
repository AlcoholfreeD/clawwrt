# ClawWRT

ClawWRT 是一个为 OpenClaw 服务的 agent 插件。

它安装在 OpenWrt 和 Chawrt 路由器上，作为 OpenClaw 在设备侧的执行组件。ClawWRT 本身不是路由器，也不是路由器固件，而是运行在路由器系统之上的轻量级代理，用来让 OpenClaw 查看设备状态并远程管理 WiFi、VPN、路由、固件以及其他相关配置。

## 项目定位

ClawWRT 解决的是一个核心问题：

OpenClaw 需要在路由器上有一个轻量级常驻服务，用来保持长连接、上报设备状态，并在设备本地执行管理指令。

ClawWRT 就是这个服务。

有了 ClawWRT 之后，OpenClaw 可以：

- 与路由器建立长连接
- 接收路由器的心跳和系统状态
- 查询和更新路由器配置
- 管理 WiFi 与中继配置
- 管理 WireGuard 和 VPN 路由
- 触发重启、固件升级等维护操作

## OpenWrt 与 Chawrt 的关系

ClawWRT 同时支持 OpenWrt 和 Chawrt。

这里需要特别说明的是，OpenWrt 和 Chawrt 是紧密相关的两类运行环境：

- OpenWrt 是底层基础路由器系统
- Chawrt 也是基于 OpenWrt 之上实现的
- Chawrt 可以理解为一个针对认证功能做了优化的 OpenWrt 版本
- ClawWRT agent 可以运行在这两种系统之上

所以文档里提到 “OpenWrt 和 Chawrt” 时，应该理解为：
Chawrt 是 OpenWrt 的增强版本之一，而这两者都可以作为 ClawWRT agent 的运行环境。

## 它是 Agent，不是路由器

ClawWRT 不是路由器产品，也不是路由器固件镜像。

它是安装在 OpenWrt 或 Chawrt 路由器上的 agent 插件，负责把路由器侧的控制能力接入 OpenClaw。

## 为什么对 Chawrt 支持更友好

ClawWRT 在 Chawrt 环境中的支持通常会更友好、集成也更顺滑。

原因很简单：

- ClawWRT agent 和 Chawrt 由同一个人维护
- 功能演进更容易保持一致
- 打包、默认配置和路由器侧集成通常更顺畅
- Chawrt 本身又对认证功能做了优化，更容易与这类控制场景配合

OpenWrt 仍然是支持目标，但如果从集成体验和维护一致性来看，Chawrt 往往会是更自然的选择。

## 在 OpenClaw 体系中的角色

典型关系如下：

1. OpenClaw 作为控制平面
2. ClawWRT 运行在路由器上
3. ClawWRT 与 OpenClaw 保持长连接
4. OpenClaw 向 ClawWRT 下发操作
5. ClawWRT 通过 `uci`、`ip`、`wifi`、`wdctlx` 等本地工具在路由器上执行

## 架构图

```mermaid
flowchart LR
    A[OpenClaw 控制平面] <--> B[ClawWRT Agent]
    B --> C[UCI 配置]
    B --> D[wdctlx 运行态]
    B --> E[网络工具]
    B --> F[系统工具]
    G[OpenWrt 路由器] --- B
    H[Chawrt 路由器] --- B
    E --> E1[ip / ifup / ifdown / wifi]
    F --> F1[wg / aw-bpfctl / reboot / sysupgrade]
```

这张图表达的是核心结构：

- OpenClaw 是控制平面
- ClawWRT 是运行在路由器上的 agent
- ClawWRT 可以部署在 OpenWrt 或 Chawrt 上
- ClawWRT 负责把 OpenClaw 的控制请求转换为路由器本地配置和运行态操作

## 消息流时序图

```mermaid
sequenceDiagram
    participant O as OpenClaw
    participant C as ClawWRT Agent
    participant L as 路由器本地工具

    C->>O: connect
    C->>O: heartbeat
    O->>C: 下发 op 请求
    C->>L: 执行本地操作
    L-->>C: 返回执行结果
    C-->>O: response
```

这张图展示的是标准控制链路：

- ClawWRT 先连接 OpenClaw
- ClawWRT 持续上报 heartbeat
- OpenClaw 下发控制请求
- ClawWRT 调用路由器本地工具执行
- ClawWRT 把执行结果回传给 OpenClaw

## 主要能力

- 基于 WebSocket 的长连接
- 心跳与系统信息上报
- 路由器状态查询
- 设备信息管理
- WiFi 配置与 WiFi 中继管理
- WireGuard 配置与 VPN 路由管理
- 可信列表管理
- 重启与固件相关操作

当前传输层状态：

- `websocket`：可用
- `mqtt`：预留为后续扩展接口

## 部署环境

ClawWRT 面向运行 OpenWrt 或 Chawrt 的路由器部署。

通常需要以下基础依赖：

- `uci`
- `ip`
- `ifup` / `ifdown`
- `wifi`
- 如果要使用依赖运行态的接口，需要有 `/tmp/wdctlx.sock`

部分功能还可能依赖：

- `wg`
- `aw-bpfctl`

## 编译

编译默认目标：

```bash
make build
```

其他编译目标：

```bash
make build-mipsel
make build-arm64
make build-x86
```

编译产物会输出到 `bin/` 目录。

## 配置

ClawWRT 的配置来源依次为：

1. 程序默认值
2. `clawwrt.main.*` 下的 UCI 配置
3. 命令行参数

常见配置项包括：

- `server_addr`
- `server_port`
- `ws_path`
- `use_ssl`
- `tls_ca_file`
- `tls_server_name`
- `tls_skip_verify`
- `protocol`
- `token`
- `device_id`
- `heartbeat_interval`
- `log_level`

UCI 配置示例：

```sh
uci set clawwrt.main=main
uci set clawwrt.main.server_addr='127.0.0.1'
uci set clawwrt.main.server_port='8001'
uci set clawwrt.main.ws_path='/ws/clawwrt'
uci set clawwrt.main.use_ssl='0'
uci set clawwrt.main.tls_ca_file='/etc/ssl/certs/chawrtd-ca.pem'
uci set clawwrt.main.tls_server_name='gateway.example.com'
uci set clawwrt.main.tls_skip_verify='0'
uci set clawwrt.main.protocol='websocket'
uci set clawwrt.main.token='your-token'
uci set clawwrt.main.device_id='your-device-id'
uci set clawwrt.main.heartbeat_interval='60'
uci commit clawwrt
```

## 运行方式

直接运行：

```bash
./bin/clawwrt-x86
```

也可以通过参数覆盖：

```bash
./bin/clawwrt-x86 \
  -a 192.168.1.10 \
  -p 8001 \
  -path /ws/clawwrt \
  -ssl \
  -tls-ca-file /etc/ssl/certs/chawrtd-ca.pem \
  -tls-server-name gateway.example.com \
  -t your-token \
  -id your-device-id \
  -hb 60 \
  --protocol websocket
```

常用参数：

- `-a`：服务器地址
- `-p`：服务器端口
- `-path`：WebSocket 路径
- `-ssl`：是否启用 TLS
- `-tls-ca-file`：用于校验证书链的 CA 证书文件
- `-tls-server-name`：证书校验时使用的 TLS Server Name 覆盖值
- `-tls-skip-verify`：跳过 TLS 证书校验，仅建议测试环境使用
- `-t`：认证 token
- `-id`：设备 ID
- `-hb`：心跳间隔
- `-l`：日志级别
- `--protocol`：`websocket` 或 `mqtt`

说明：`mqtt` 当前只是预留扩展位，暂未实现。

## 典型工作流程

ClawWRT 启动后会：

1. 加载路由器侧配置
2. 连接 OpenClaw
3. 发送 `connect`
4. 周期性发送 `heartbeat`
5. 接收 OpenClaw 下发的控制操作
6. 在路由器本地执行相应操作

## 常见问题

- 如果 WSS 连接失败，请检查 `tls_ca_file`、`tls_server_name` 以及服务端证书是否与主机名匹配
- 如果连接失败，请检查 `server_addr`、`server_port`、`ws_path`、`use_ssl` 和 `token`
- 如果运行态控制接口失败，请确认 `/tmp/wdctlx.sock` 是否存在
- 如果 WiFi 或 VPN 操作失败，请确认路由器上的相关工具是否已安装
- 如果未显式配置 `device_id`，ClawWRT 会尝试从 `br-lan` 或 `eth0` 自动获取

## 许可证

详见 [LICENSE](/home/liudf/work/wifidogx/clawwrt/LICENSE)。

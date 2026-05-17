# ClawWRT

ClawWRT is an agent plugin built for OpenClaw.

It is installed on OpenWrt and Chawrt routers as the device-side execution component for OpenClaw. ClawWRT itself is not a router, and it is not router firmware. It is a lightweight agent running on top of the router system so OpenClaw can view device status and remotely manage WiFi, VPN, routing, firmware, and other related settings.

## Project Positioning

ClawWRT solves one core problem:

OpenClaw needs a lightweight resident service on the router that can keep a long-lived connection, report device status, and execute management commands locally on the device.

ClawWRT is that service.

With ClawWRT, OpenClaw can:

- establish a persistent connection with the router
- receive heartbeat and system status from the router
- query and update router configuration
- manage WiFi and relay settings
- manage WireGuard and VPN routes
- trigger maintenance actions such as reboot and firmware upgrade

## OpenWrt and Chawrt

ClawWRT supports both OpenWrt and Chawrt.

These two environments are closely related:

- OpenWrt is the underlying base router operating system
- Chawrt is also built on top of OpenWrt
- Chawrt can be understood as an OpenWrt variant optimized for authentication-related capabilities
- the ClawWRT agent can run on both OpenWrt and Chawrt

So when this document refers to "OpenWrt and Chawrt", it should be understood this way:
Chawrt is one enhanced OpenWrt-based variant, and both OpenWrt and Chawrt can serve as runtime environments for the ClawWRT agent.

## It Is an Agent, Not a Router

ClawWRT is not a router product, and it is not a router firmware image.

It is an agent plugin installed on routers running OpenWrt or Chawrt, and its role is to expose router-side control capability to OpenClaw.

## Why Chawrt Support Is Friendlier

ClawWRT support is usually friendlier and more smoothly integrated in the Chawrt environment.

The reasons are straightforward:

- the ClawWRT agent and Chawrt are maintained by the same person
- feature evolution is easier to keep aligned
- packaging, default settings, and router-side integration are usually smoother
- Chawrt itself already includes optimizations around authentication-related scenarios

OpenWrt remains a supported target, but from the perspective of integration experience and maintenance consistency, Chawrt is often the more natural choice.

## Role in the OpenClaw Stack

The typical relationship is:

1. OpenClaw acts as the control plane
2. ClawWRT runs on the router
3. ClawWRT keeps a persistent connection with OpenClaw
4. OpenClaw sends operations to ClawWRT
5. ClawWRT executes them locally through tools such as `uci`, `ip`, `wifi`, and `wdctlx`

## Architecture Diagram

```mermaid
flowchart LR
    A[OpenClaw Control Plane] <--> B[ClawWRT Agent]
    B --> C[UCI Config]
    B --> D[wdctlx Runtime]
    B --> E[Network Tools]
    B --> F[System Tools]
    G[OpenWrt Router] --- B
    H[Chawrt Router] --- B
    E --> E1[ip / ifup / ifdown / wifi]
    F --> F1[wg / aw-bpfctl / reboot / sysupgrade]
```

This diagram shows the core structure:

- OpenClaw is the control plane
- ClawWRT is the agent running on the router
- ClawWRT can be deployed on OpenWrt or Chawrt
- ClawWRT translates OpenClaw control requests into local router configuration and runtime operations

## Message Flow Diagram

```mermaid
sequenceDiagram
    participant O as OpenClaw
    participant C as ClawWRT Agent
    participant L as Local Router Tools

    C->>O: connect
    C->>O: heartbeat
    O->>C: send op request
    C->>L: execute local action
    L-->>C: return result
    C-->>O: response
```

This diagram shows the standard control flow:

- ClawWRT first connects to OpenClaw
- ClawWRT continuously reports heartbeat
- OpenClaw sends a control request
- ClawWRT calls local router tools to execute it
- ClawWRT returns the execution result back to OpenClaw

## Main Capabilities

- WebSocket-based long connection
- heartbeat and system information reporting
- router status query
- device information management
- WiFi configuration and WiFi relay management
- WireGuard configuration and VPN route management
- trusted list management
- reboot and firmware-related actions

Current transport status:

- `websocket`: available
- `mqtt`: reserved as a future extension interface

## Deployment Environment

ClawWRT is intended to be deployed on routers running OpenWrt or Chawrt.

Typical required dependencies:

- `uci`
- `ip`
- `ifup` / `ifdown`
- `wifi`
- `/tmp/wdctlx.sock` for APIs that depend on runtime state

Some features may also require:

- `wg`
- `aw-bpfctl`

## Build

Build the default target:

```bash
make build
```

Other build targets:

```bash
make build-mipsel
make build-arm64
make build-x86
```

Build outputs are placed under `bin/`.

## Configuration

ClawWRT reads configuration in this order:

1. built-in defaults
2. UCI configuration under `clawwrt.main.*`
3. command-line flags

Common configuration items:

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

Example UCI configuration:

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

## Running

Run directly:

```bash
./bin/clawwrt-x86
```

Or override settings with flags:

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

Common flags:

- `-a`: server address
- `-p`: server port
- `-path`: WebSocket path
- `-ssl`: enable TLS
- `-tls-ca-file`: CA certificate used to verify the chawrtd certificate
- `-tls-server-name`: override the TLS Server Name used during certificate verification
- `-tls-skip-verify`: skip TLS certificate verification (only for testing)
- `-t`: authentication token
- `-id`: device ID
- `-hb`: heartbeat interval
- `-l`: log level
- `--protocol`: `websocket` or `mqtt`

Note: `mqtt` is currently reserved as an extension path and is not implemented yet.

## Typical Workflow

After startup, ClawWRT will:

1. load router-side configuration
2. connect to OpenClaw
3. send `connect`
4. periodically send `heartbeat`
5. receive control operations from OpenClaw
6. execute the corresponding actions locally on the router

## Troubleshooting

- If WSS connection fails, check `tls_ca_file`, `tls_server_name`, and whether the server certificate matches the hostname
- If connection fails, check `server_addr`, `server_port`, `ws_path`, `use_ssl`, and `token`
- If runtime-state control APIs fail, confirm `/tmp/wdctlx.sock` exists
- If WiFi or VPN actions fail, verify the required tools are installed on the router
- If `device_id` is not explicitly configured, ClawWRT will try to derive it from `br-lan` or `eth0`

## License

See [LICENSE](/home/liudf/work/wifidogx/clawwrt/LICENSE).

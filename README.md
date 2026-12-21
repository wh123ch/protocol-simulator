# 协议模拟器 (ProtoSim)

运行于 Windows 10 / 11 的桌面多协议模拟器，采用 **Go + Wails v2 + Vue 3 + Element Plus** 开发，提供两个独立可执行文件：

- **服务端模拟器**：`ProtocolSim-Server.exe`（构建产物位于 `apps/server/build/bin/`）
- **客户端模拟器**：`ProtocolSim-Client.exe`（构建产物位于 `apps/client/build/bin/`）

两个程序均内置统一的协议插件注册表，支持多协议动态切换；**模拟运行期间锁定协议切换，停止模拟后方可切换**（前后端双重校验）。

## 支持的协议（29 种）

| 顺序 | 协议 ID | 显示名称 | 默认端口 / 传输 | 核心能力概述 |
|---:|---|---|---|---|
| 1 | `modbus-tcp` | Modbus-TCP | TCP `502` | Modbus AP V1.1b3 / TCP/IP 实现指南 V1.0b，12 个公共功能码（含 `0x2B/0x0E`）、多从站、周期轮询、异常注入 |
| 2 | `mms` | MMS | TCP `102` | ISO 9506-2 / IEC 61850-8-1 完整 OSI 栈（TPKT/COTP/Session/Presentation/ACSE/MMS）、VMD/数据集、文件服务（含 `ObtainFile`）、周期轮询 |
| 3 | `iec104` | IEC104 | TCP `2404` | IEC 60870-5-104 完整 APCI（I/S/U，`t0/t1/t2/t3`，`k/w`）、常用全系列 ASDU、SBO/直控、文件传输、周期轮询 |
| 4 | `ftp` | FTP | TCP `21` | 主动/被动双通道（`PORT`/`EPRT`/`PASV`/`EPSV`）、UTF-8、`MLSD`/`MLST`、`SIZE`/`MDTM`/`REST`、断点续传 |
| 5 | `dnp3` | DNP3 | TCP `20000` | IEEE 1815-2012、FT3 CRC-16、Class 0–3、SBO/CROB、AO、冻结、主动上报、对时 |
| 6 | `telnet` | Telnet | TCP `23` | NVT、IAC 协商、`ECHO`/`SGA`/`NAWS`/`TTYPE`、安全模拟设备 CLI |
| 7 | `s7` | S7 | TCP `102` | 西门子 S7comm（TPKT/COTP、`SetupComm`、Read/Write Var、SZL、PLC 控制） |
| 8 | `mqtt` | MQTT | TCP `1883` | v3.1.1 / v5.0、QoS 0/1/2、保留消息/遗嘱、通配符与共享订阅 |
| 9 | `http` | HTTP | TCP `80` | HTTP/1.1 原始报文引擎、Keep-Alive、Chunked、`ETag`/`304`、`100-continue`、REST 模拟、文件上传与下载 |
| 10 | `opcua` | OPC UA | TCP `4840` | UA Binary、`Basic256Sha256`、`Browse`/`Read`/`Write`/`History`/`Call`/订阅 |
| 11 | `enip` | ENIP | TCP/UDP `44818`、UDP `2222` | EtherNet/IP 与 CIP、UDP `44818` 发现（`ListIdentity`/`Services`/`Interfaces`）、UDP `2222` Class 1 隐式 I/O、Tag 读写/分片、`Forward Open`、`Multiple Service Packet` |
| 12 | `coap` | CoAP | UDP/TCP `5683` | RFC 7252/6690/7641/7959/8132/8323、重传去重、Separate Response、`ETag`/Observe/Block、`FETCH`/`PATCH`/`iPATCH`、CoAP over TCP |
| 13 | `profinet-io` | PROFINET-IO | UDP `34964` / RT 模拟 `34965` | DCE/RPC、多块 `AR`/`IOCR`/`AlarmCR`/`ExpectedSubmodule`/`ModuleDiffBlock`、I&M0–I&M4 及诊断记录、告警、GSDML XML 解析、UDP RT 循环 I/O 仿真 |
| 14 | `snmp` | SNMP | UDP `161` / Trap `162` | v1/v2c/v3（RFC 1157/3414/3415/3416/3430/7860）、TrapV1、HMAC-MD5/SHA1/SHA224/SHA256/SHA384/SHA512、CBC-DES/AES128/192/256、VACM、原子 SET 回滚、SNMP over TCP、SMI `.mib` 解析 |
| 15 | `sip` | SIP | UDP/TCP `5060` / TLS `5061` | RFC 3261/3262/3311/3515/6665/2976/3550/8866、Digest `401`/`407`、`PRACK`、re-INVITE Hold/Resume、`REFER`/`INFO`/`UPDATE`/`SUBSCRIBE`/`NOTIFY`、SIPS/TLS、PCMU RTP UDP 回显 |
| 16 | `trdp` | TRDP | PD UDP `17224` / MD UDP+TCP `17225` | IEC 61375-2-3、PD 周期发布与组播、拓扑校验、Typed Dataset、SDTv2/SC-32、`Pr`/`Pp`/`Pd`/`Mn`/`Mr`/`Mp`/`Mq`/`Mc` |
| 17 | `oracle` | ORACLE | TCP `1521` / TCPS `2484` | Oracle TNS + 二进制 TTC 帧（`OSESSKEY`/`OAUTH` HMAC-SHA256、`OALL8`/`OPING`/`OCOMMIT`/`OROLLBACK`）、TCPS/TLS、多表事务性内存 SQL 引擎 |
| 18 | `bacnet-ip` | BACnet/IP | UDP `47808` | ASHRAE 135 Annex J、BVLC/BBMD/FDT、Who-Is/Who-Has、RP/RPM/WP/WPM、16 级 PriorityArray、COV 订阅推送、AtomicRead/WriteFile、Create/DeleteObject、DCC/Reinit |
| 19 | `knxnet-ip` | KNXnet/IP | UDP `3671` | ISO/IEC 14543、Search/Description/Connect/Heartbeat/Disconnect、Tunneling cEMI (`L_Data.req/con/ind`)、Routing（可选组播 `224.0.23.12`）、DPT 1/5/9/14/16/20 |
| 20 | `dlms-cosem` | DLMS/COSEM | TCP `4059` | IEC 62056 TCP Wrapper (`0x0001`)、ACSE `AARQ/AARE` (LLS)、xDLMS `GET/SET/ACTION`、COSEM 数据类型与 OBIS 对象模型 |
| 21 | `hart-ip` | HART-IP | TCP/UDP `5094` | HCF_SPEC-085、Session Initiate/Close/Keep-Alive、Pass-Through HART PDU + LRC + Packed-ASCII、CMD `0/1/2/3/6/9/12/13/14/16/17/18/33/48` |
| 22 | `secs-gem` | SECS/GEM | TCP `5000` | SEMI E37/E5/E30 HSMS、`Select`/`Linktest`/`Separate`、递归 SECS-II 编解码、`S1/S2/S5/S6/S10` 与 SML 展示 |
| 23 | `sparkplug-b` | Sparkplug B | TCP `1883` | Eclipse Sparkplug 3.0.0、内置 MQTT 3.1.1 Broker + EdgeNode + HostApp、Protobuf 载荷、`NBIRTH`/`DBIRTH`/`DDATA`/`NCMD`/`DCMD`/`STATE`、Rebirth |
| 24 | `mtconnect` | MTConnect | HTTP `5000` | ANSI/MTC1.4 CNC 机床采集、XML Agent `/probe`/`/current`/`/sample`/`/assets` |
| 25 | `hj212` | HJ 212 | TCP `9000` | 生态环境部 HJ 212-2017、`##` 长度 + `CP=&&...&&` + `CRC16(0xA001)`、`CN=2011/2051/2061/2031/3020` 与 `9014/9011` 及平台指令下发 |
| 26 | `ocpp` | OCPP | WS `8887` | OCPP 1.6J (`ocpp1.6`)、BootNotification/Heartbeat/Authorize/StatusNotification/Start+StopTransaction/MeterValues、CSMS RemoteStart/Stop/Reset |
| 27 | `amqp` | AMQP | TCP `5672` | AMQP 0-9-1 嵌入式 Broker + 客户端、Exchange/Queue/Bind、`Basic.Publish`/`Consume`/`Deliver` |
| 28 | `fins` | FINS | TCP/UDP `9600` | 欧姆龙 PLC 以太网协议、FINS/TCP 节点握手、`0101`/`0102`/`0501`、`DM`/`CIO`/`WR`/`HR` 读写 |
| 29 | `mc` | MC / SLMP | TCP `5000` | 三菱 MELSEC 3E/4E 二进制帧、`0401`/`1401`/`0101`、`D`/`W`/`R`/`ZR`/`M`/`X`/`Y`/`B` 字与位读写 |

## 已知边界与限制

- **PROFINET-IO L2 EtherType `0x8892`（RT/IRT、DCP、LLDP、PTCP）**：在 Windows 上需要 Npcap/原始套接字管理员驱动，当前循环 I/O 使用 UDP `34965` 仿真。
- **CoAP DTLS（`coaps://` `5684`）**：Go 标准库不包含 DTLS，当前未引入第三方 DTLS 依赖。
- **Oracle TNS/TTC**：二进制 TTC 交互已在内置服务端与客户端之间完成验证，但不等同于官方 `sqlplus` / JDBC Thin 的完整私有协议与全功能 RDBMS。
- **新增 12 协议的进阶可选项边界**：
  - `BACnet/IP` 暂不含 APDU 多段分片与 BACnet/SC TLS；`KNXnet/IP` 暂不含 KNX IP Secure 与 Device Management；`DLMS/COSEM` 暂不含 HLS-GMAC 加密、HDLC 帧与分块传输；`HART-IP` 暂不含 TLS/DTLS v2 与 Burst 发布；`SECS/GEM` 暂不含 Recipe (`S7`) 与动态事件报告 (`S2F33/35`)；`Sparkplug B` 暂不含 Template/DataSet/TLS；`MTConnect` 暂不含 multipart 流式采样与 XPath 过滤；`HJ 212` 暂不含分包传输与国密加密；`OCPP` 当前实现 `1.6J`（不含 `2.0.1` 与 WSS）；`AMQP` 当前实现 `0-9-1`（不含 `1.0` 与 topic 通配路由）；`FINS` 暂不含位级指令与路由表；`MC/SLMP` 当前实现 3E/4E 二进制 TCP 帧（不含 ASCII 帧与随机读写）。

## 目录结构

```text
.
├── .github/                  # GitHub Actions CI、PR 与 Issue 模板
├── apps/
│   ├── server/               # Wails 服务端工程 (ProtocolSim-Server.exe)
│   └── client/               # Wails 客户端工程 (ProtocolSim-Client.exe)
├── core/                     # 协议无关核心框架（插件接口、状态机、日志总线、Wails bridge）
├── protocols/
│   ├── all/all.go            # 统一注册 17 个协议并设定显示顺序
│   └── <protocol>/           # 各协议独立实现、配置管理、编解码与测试
├── web/                      # Vue 3 + Element Plus 共用前端源码
├── CONTRIBUTING.md           # 贡献、提交流程与新增协议指南
├── go.mod / go.sum           # Go 模块定义 (Go 1.24+)
└── .gitignore / .gitattributes
```

## 配置文件约定

服务端为每个协议维护独立的 JSON 配置文件，默认保存在服务端可执行文件同级目录（如 `modbus-tcp-server.json`、`iec104-server.json`、`snmp-server.json`）；首次启动若不存在会自动生成默认配置，并支持在界面中保存、重载、打开、另存为与恢复默认。运行时配置文件已被 `.gitignore` 忽略（`*-server.json`）。

## 环境要求

- **操作系统**：Windows 10 / 11（自带或自动提示安装 WebView2 运行时）
- **Go**：`1.24+`（见 [go.mod](go.mod)）
- **Node.js**：`20+`（前端依赖见 [web/package.json](web/package.json)）
- **Wails CLI**：`v2`（构建桌面可执行文件时需要）

## 测试与构建

```powershell
# 1. 静态检查与全部单元测试 / 端到端测试
go vet ./...
go test -timeout 60s ./core ./protocols/...

# 2. 安装前端依赖并分别构建前后端静态资源
npm --prefix web ci
npm --prefix web run build:server
npm --prefix web run build:client

# 3. 构建两个独立 Windows 可执行文件
Push-Location apps/server
wails build
Pop-Location

Push-Location apps/client
wails build
Pop-Location
```

构建产物位置：

- `apps/server/build/bin/ProtocolSim-Server.exe`
- `apps/client/build/bin/ProtocolSim-Client.exe`

## 参与贡献与新增协议

请参阅 [CONTRIBUTING.md](CONTRIBUTING.md) 了解分支与提交规范、本地校验命令以及新增协议插件的标准步骤。

## 许可与说明

本项目源代码采用 [MIT License](LICENSE) 开源许可。

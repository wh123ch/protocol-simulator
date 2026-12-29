# 协议模拟器 (ProtoSim)

运行于 Windows 10 / 11 的桌面多协议模拟器，采用 **Go + Wails v2 + Vue 3 + Element Plus** 开发，提供两个独立可执行文件：

- **服务端模拟器**：`ProtocolSim-Server.exe`（构建产物位于 `apps/server/build/bin/`）
- **客户端模拟器**：`ProtocolSim-Client.exe`（构建产物位于 `apps/client/build/bin/`）

两个程序均内置统一的协议插件注册表，支持多协议搜索与动态切换、可拖拽缩放/折叠的报文与事件日志面板、统一 TX/RX 逐字段解析、TCP 协议自动重连，以及基于真实/虚拟串口（`go.bug.st/serial`）的串口参数配置；**模拟运行期间锁定协议切换，停止模拟后方可切换**（前后端双重校验）。

## 支持的协议（60 种）

| 顺序 | 协议 ID | 显示名称 | 默认端口 / 传输 | 核心能力概述 |
|---:|---|---|---|---|
| 1 | `modbus-tcp` | Modbus-TCP | TCP `502` | Modbus AP V1.1b3 / TCP/IP 实现指南 V1.0b，12 个公共功能码（含 `0x2B/0x0E`）、多从站、周期轮询、异常注入 |
| 2 | `modbus-rtu` | Modbus-RTU | 纯串口 `9600 8E1` | Modbus Serial Line V1.02 真实串口 RS-232/RS-485（无 TCP 透传）、CRC-16、`t3.5` 帧间隔、广播 `0`、串口诊断功能码（`0x07`/`0x08`/`0x0B`/`0x11`），交互对齐 Modbus-TCP |
| 3 | `modbus-ascii` | Modbus-ASCII | 纯串口 `9600 7E1` | Modbus Serial Line V1.02 §2.5.2 真实串口 RS-232/RS-485（无 TCP 透传）、`:`…`CRLF` 帧（上限 `513` 字符）、LRC 二进制补码、广播 `0`、12 个公共 + 4 个串口诊断功能码，原生接入 3 类通用服务端治理页 |
| 4 | `mms` | MMS | TCP `102` | ISO 9506-2 / IEC 61850-8-1 完整 OSI 栈（TPKT/COTP/Session/Presentation/ACSE/MMS）、VMD/数据集、文件服务（含 `ObtainFile`）、周期轮询 |
| 5 | `iec104` | IEC104 | TCP `2404` | IEC 60870-5-104 完整 APCI（I/S/U，`t0/t1/t2/t3`，`k/w`）、常用全系列 ASDU、SBO/直控、文件传输、周期轮询 |
| 6 | `iec101` | IEC101 | 纯串口 `9600 8E1` | IEC 60870-5-101 真实串口（无 TCP 透传）、FT 1.2 帧（`0xE5`/固定/可变）、平衡式/非平衡式（`ACD`/Class 1 & Class 2/`FCB` 重发/广播 `FC=4`）、`0/1/2B` 链路地址、`1/2B` COT/CA、`1/2/3B` IOA、`CP24Time2a`/`CP56Time2a`、测试命令 `104`、延时获得 `106`、SBO/直控、文件传输、3 类通用服务端治理页 |
| 7 | `ftp` | FTP | TCP `21` | 主动/被动双通道（`PORT`/`EPRT`/`PASV`/`EPSV`）、UTF-8、`MLSD`/`MLST`、`SIZE`/`MDTM`/`REST`、断点续传 |
| 8 | `tftp` | TFTP | UDP `69` | RFC 1350/2347/2348/2349/7440（`netascii`/`octet`、每传输独立临时 TID、`blksize`/`timeout`/`tsize`/`windowsize` 选项协商、拒绝时自动回退 RFC 1350、防 SAS 综合征、路径穿越防护与文件目录管理、3 类通用服务端治理页） |
| 9 | `dnp3` | DNP3 | TCP `20000` | IEEE 1815-2012、FT3 CRC-16、Class 0–3、SBO/CROB、AO、冻结、主动上报、对时 |
| 10 | `telnet` | Telnet | TCP `23` | NVT、IAC 协商、`ECHO`/`SGA`/`NAWS`/`TTYPE`、安全模拟设备 CLI |
| 11 | `s7` | S7 | TCP `102` | 西门子 S7comm（TPKT/COTP、`SetupComm`、Read/Write Var、SZL、PLC 控制） |
| 12 | `mqtt` | MQTT | TCP `1883` | v3.1.1 / v5.0、QoS 0/1/2、保留消息/遗嘱、通配符与共享订阅 |
| 13 | `http` | HTTP | TCP `80` | HTTP/1.1 原始报文引擎、Keep-Alive、Chunked、`ETag`/`304`、`100-continue`、REST 模拟、文件上传与下载 |
| 14 | `http2` | HTTP/2 | TCP `8080` (`h2c`) / TLS `h2` | RFC 9113/7541 纯 Go 二进制帧引擎、完整 HPACK（静态表/动态表/Huffman 编解码）、10 类帧解析、多路复用、流控与 `CONTINUATION`、自动证书 `h2` ALPN、自定义路由与 3 类通用服务端治理页 |
| 15 | `opcua` | OPC UA | TCP `4840` | UA Binary、`Basic256Sha256`、`Browse`/`Read`/`Write`/`History`/`Call`/订阅 |
| 16 | `enip` | ENIP | TCP/UDP `44818`、UDP `2222` | EtherNet/IP 与 CIP、UDP `44818` 发现（`ListIdentity`/`Services`/`Interfaces`）、UDP `2222` Class 1 隐式 I/O、Tag 读写/分片、`Forward Open`、`Multiple Service Packet` |
| 17 | `coap` | CoAP | UDP/TCP `5683` | RFC 7252/6690/7641/7959/8132/8323、重传去重、Separate Response、`ETag`/Observe/Block、`FETCH`/`PATCH`/`iPATCH`、CoAP over TCP |
| 18 | `dds` | DDS | UDP `7400` / 组播 `239.255.0.1` | OMG DDSI-RTPS v2.5（§9.6.2 端口公式、SPDP/SEDP 自动发现、QoS RxO 兼容校验、`DATA`/`HEARTBEAT`/`ACKNACK`/`GAP`/`INFO_TS`/`INFO_DST`、`TRANSIENT_LOCAL` 重放与 `PID_STATUS_INFO` 注销、3 类通用服务端治理页） |
| 19 | `dhcp` | DHCP | UDP `67` / `68` | RFC 2131 / 2132（服务端/客户端均支持纯 Go Npcap L2 全双工收发：服务端绑定选定网卡收请求，单播 `OFFER`/`ACK` 与 `B=1`/`NAK` 广播均经该网卡直发，避开多网卡路由与防火墙丢包；客户端首次 `DISCOVER`/`SELECTING`/`INIT-REBOOT`/`DECLINE` 严格 `srcIP=0.0.0.0`、`srcMAC=chaddr` 并可接收单播 `OFFER`/`ACK`；完整 DORA/续租/重绑/释放/冲突/INFORM、地址池与静态保留、Option 52 Overload、批量多 DHCP-Client、3 类通用服务端治理页） |
| 20 | `profibus-dp` | PROFIBUS-DP | 纯串口 `9600 8E1` | PROFIBUS FDL/DP-V0 纯串口 RS-485（`SD1~SD4`/`SC`、FCS、DAE/SAE、SAP、DPM1 状态机、`Slave_Diag`/`Set_Prm`/`Chk_Cfg`/`Global_Control`/`Data_Exchange`、`FC_DH` 再诊断、GSD 导入、3 类通用服务端治理页） |
| 21 | `profinet-io` | PROFINET-IO | UDP `34964` / `RT_CLASS_UDP` `34962` | DCE/RPC（LE/BE `drep`、标准 4B `PNIOStatus` 与 `IODWrite/ReadResHeader`）、完整 `AR`/`IOCR`/`AlarmCR`/`ExpectedSubmodule`/`ModuleDiffBlock`、I&M0–I&M4（含块头剥离）、标准 `RT_CLASS_UDP` 循环 I/O 与 `RTA-PDU` 报警推送确认、GSDML XML 解析、3 类通用服务端治理页 |
| 22 | `ethercat` | EtherCAT | UDP/TCP `34980` (`0x88A4`) | ETG.1000 主/从模拟（多从站级联虚拟 ESC、15 条命令含 `APRD/APWR/FPRD/FPWR/BRD/BWR/LRD/LWR/LRW/ARMW/FRMW`、严格 ESM 状态机矩阵、`FMMU`/`SM`/`DC`、CoE/SDO 加速+分段+Abort+SDO Info、FoE、SoE、EoE、3 类通用服务端治理页） |
| 23 | `can` | CAN (SLCAN) | 纯串口 `115200 8N1` | Classic CAN 2.0A/B 与 Lawicel SLCAN ASCII 串口适配器协议（`t`/`T`/`r`/`R`/`e`/`s`/`S0..S8`/`O`/`L`/`C`/`F`、含 CAN FD `dlc2len` 辅助）、ECU 自动应答/周期帧/错误帧注入、3 类通用服务端治理页 |
| 24 | `canopen` | CANopen | 纯串口 `115200 8N1` (SLCAN) | CiA 301/305（复用 `can` SLCAN 通道：预定义 11-bit COB-ID、NMT/Boot-up/HB/Node Guarding RTR、SYNC 计数器/TIME/EMCY+`0x1003` FIFO、TPDO/RPDO 双缓冲、SDO 加速/分段/块传输+`CRC-16-CCITT`+32 项 Abort、OD、LSS 含 Fastscan、3 类通用服务端治理页） |
| 25 | `devicenet` | DeviceNet | 纯串口 `115200 8N1` (SLCAN) | ODVA CIP Vol.3（复用 `can` SLCAN 通道：严格 11-bit 标准数据帧、Group 1~4 ID、Duplicate MAC ID 探测、Poll/Bit-Strobe、Explicit `8/8`/`8/16`/`16/8`/`16/16`/Packed EPATH、分片头、Group 3 UCMM `0x4B/0x4C`、Identity/MR 及已标注边界的基础 `0x03`/`0x04`、3 类通用服务端治理页） |
| 26 | `snmp` | SNMP | UDP `161` / Trap `162` | v1/v2c/v3（RFC 1157/3414/3415/3416/3430/7860）、TrapV1、HMAC-MD5/SHA1/SHA224/SHA256/SHA384/SHA512、CBC-DES/AES128/192/256、VACM、原子 SET 回滚、SNMP over TCP、SMI `.mib` 解析 |
| 27 | `sip` | SIP | UDP/TCP `5060` / TLS `5061` | RFC 3261/3262/3311/3515/6665/2976/3550/8866、Digest `401`/`407`、`PRACK`、re-INVITE Hold/Resume、`REFER`/`INFO`/`UPDATE`/`SUBSCRIBE`/`NOTIFY`、SIPS/TLS、PCMU RTP UDP 回显 |
| 28 | `trdp` | TRDP | PD UDP `17224` / MD UDP+TCP `17225` | IEC 61375-2-3、PD 周期发布与组播、拓扑校验、Typed Dataset、SDTv2/SC-32、`Pr`/`Pp`/`Pd`/`Mn`/`Mr`/`Mp`/`Mq`/`Mc` |
| 29 | `oracle` | ORACLE | TCP `1521` / TCPS `2484` | Oracle TNS + 二进制 TTC 帧（`OSESSKEY`/`OAUTH` HMAC-SHA256、`OALL8`/`OPING`/`OCOMMIT`/`OROLLBACK`）、TCPS/TLS、多表事务性内存 SQL 引擎 |
| 30 | `bacnet-ip` | BACnet/IP | UDP `47808` / WSS | ASHRAE 135 Annex J、BVLC/BBMD/FDT、Who-Is/Who-Has、RP/RPM/WP/WPM、16 级 PriorityArray、COV 订阅推送、AtomicRead/WriteFile（含 Record 模式）、APDU 分片重组、BACnet/SC (`wss://` TLS)、Create/DeleteObject、DCC/Reinit |
| 31 | `knxnet-ip` | KNXnet/IP | UDP/TCP `3671` | ISO/IEC 14543、Search/Extended Search (`0x020B`/`0x020C`)/Description/Connect/Heartbeat/Disconnect、Tunneling（UDP/TCP）cEMI、KNX IP Secure (`0x0950` AES-128-CTR + CBC-MAC)、设备管理 (`M_PropRead`)、Routing（可选组播 `224.0.23.12`）、DPT 1/5/9/14/16/20 |
| 32 | `dlms-cosem` | DLMS/COSEM | TCP `4059` | IEC 62056 TCP Wrapper (`0x0001`) 与 HDLC-over-TCP (`0x7E`/X-25 CRC)、ACSE `AARQ/AARE` (LLS)、HLS-GMAC (AES-128-GCM)、xDLMS `GET/SET/ACTION`、分块传输、`GET-With-List` (`0xC0 0x03`)、Profile Generic (`Class 7`) |
| 33 | `hart-ip` | HART-IP | TCP/UDP/TLS `5094` | HCF_SPEC-085、Session Initiate/Close/Keep-Alive、TCP/TLS v2 监听、Audit Log (`0x05`)、Burst Publish (`0x02`)、Pass-Through HART PDU + LRC + Packed-ASCII、CMD `0/1/2/3/6/9/11/12/13/14/15/16/17/18/19/33/35/48` |
| 34 | `secs-gem` | SECS/GEM | TCP `5000` | SEMI E37/E5/E30 HSMS、`Select`/`Deselect`/`Linktest`/`Separate`、递归 SECS-II 编解码、`S1/S2/S5/S6/S10`、动态报告 (`S2F33/35/37`)、Recipe 配方管理 (`S7F1/3/5/17/19`) 与 SML 展示 |
| 35 | `sparkplug-b` | Sparkplug B | TCP `1883` / TLS `8883` | Eclipse Sparkplug 3.0.0、内置 MQTT 3.1.1 Broker (含 MQTTS/TLS) + EdgeNode + HostApp、Protobuf 载荷（含 `DataSet`/`PropertySet`/`Template` 编码）、`NBIRTH`/`NDEATH`/`DBIRTH`/`DDATA`/`NCMD`/`DCMD`/`STATE`、Rebirth |
| 36 | `mtconnect` | MTConnect | HTTP `5000` | ANSI/MTC1.4 CNC 机床采集、XML Agent `/probe`/`/current`/`/sample`/`/assets`、`path=` 过滤、`<Condition>`（`Normal`/`Warning`/`Fault`）、multipart `/sample?interval=` 流式采样与 JSON 输出模式 |
| 37 | `hj212` | HJ 212 | TCP `9000` | 生态环境部 HJ 212-2017、`##` 长度 + `CP=&&...&&` + `CRC16(0xA001)`、`PNUM`/`PNO` 分包与乱序重组、`CN=2011/2051/2061/2031/3020` 与 `9014/9011/9012 (ExeRtn)`、纯 Go GB/T 32907-2016 SM4-CBC 加解密 |
| 38 | `ocpp` | OCPP | WS/WSS `8887` | OCPP 1.6J (`ocpp1.6`) 与 2.0.1 (`ocpp2.0.1`) 子协议、WSS/TLS + HTTP Basic Auth、`ChangeConfiguration`/`GetConfiguration`/`UnlockConnector`/`ChangeAvailability` 持久化状态、交易与 `TransactionEvent` |
| 39 | `amqp` | AMQP | TCP `5672` / TLS `5671` | AMQP 0-9-1 嵌入式 Broker (含 AMQPS/TLS) + 客户端、topic 通配路由 (`*`/`#`)、`Basic.Ack`/`Reject`/`Nack` (含 requeue)、`Basic.Get`、`Confirm.Select` 及 AMQP 1.0 帧/Performative 编解码回环 |
| 40 | `fins` | FINS | TCP/UDP `9600` | 欧姆龙 PLC 以太网协议、FINS/TCP 节点握手、`0101`/`0102`/`0501`、`DM`/`CIO`/`WR`/`HR` 字与位级读写、强制置位/复位 (`2301`/`2302`)、时钟读写 (`0701`/`0702`) 与路由表/`GCT` 递减校验 |
| 41 | `mc` | MC / SLMP | TCP/UDP `5000` | 三菱 MELSEC 3E/4E 二进制与 ASCII 帧、TCP/UDP 传输、`0401`/`1401`/`0101`、随机读写 (`0403`/`1402`)、`D`/`W`/`R`/`ZR`/`M`/`X`/`Y`/`B` 字与位读写 |
| 42 | `jtt808` | JT/T 808 | TCP `7600` | 车联网部标 JT/T 808-2013/2019、`0x7E` 帧/转义/BCC、终端注册/鉴权/心跳/位置汇报、参数配置与查询 |
| 43 | `gbt32960` | GB/T 32960 | TCP `32960` | 新能源汽车远程服务与管理国标（GB/T 32960.3-2016）、`0x2323` 帧/BCC、30B 登入/17 位 VIN 校验、TLV 实时/补发/登出/心跳/校时 |
| 44 | `dlt645` | DL/T 645-2007 | 纯串口 `2400 8E1` | 多功能电能表通信规约（无 TCP 透传）、`FE` 前导符、6B BCD 地址、`+33H/-33H` 数据域、CS 校验、电能/电压/电流/功率/时间标识读写 |
| 45 | `dlt698` | DL/T 698.45 | 串口 `9600 8E1` / TCP `6980` | 面向对象用电信息采集协议（DL/T 698.45-2017）、`0x68` 帧、CRC-16/X.25 HCS+FCS、`LINK`/`CONNECT`/`GET`/`SET`/`ACTION` 与常用 OAD |
| 46 | `qgdw1376` | Q/GDW 1376.1 | TCP `9001` / 串口 `9600 8E1` | 国网集抄终端主站通信协议（2013）、双 `0x68`/双 `L` 帧、地址/广播校验、完整 F25 (67B)、`AFN 0x00~0x10`、CS 校验 |
| 47 | `qgdw273` | QGDW273 | TCP `2404` | Q/GDW 273-2009 附录 A 继电保护故障信息系统主—子站规约（APCI+13位长度/2048B、2B ASDU地址、7B CP56Time2a、通用分类、定值两步写、录波/一般文件与断点续传、故障历史、3 类通用服务端治理页） |
| 48 | `sl651` | SL 651-2014 | TCP/UDP `6510` | 水文监测数据通信规约、`7E7E` 帧/`STX`/`SYN`/`ETX`/`ETB`、CRC-16/MODBUS（大端）、密码脱敏、站址/密码校验、心跳/定时/加报/召测 |
| 49 | `szy206` | SZY 206-2016 | TCP/UDP `6060` | 水资源监测数据传输规约、`0x68 L 0x68` 帧、`DIV`/`PW`/`Tp`、CRC-8（`0xE5`）、`AFN 0x02/0x10~0x12/0xB0/0xB1/0xC0` 与 BCD 监测 |
| 50 | `cjt188` | CJ/T 188 | 纯串口 `2400 8E1` | 户用计量仪表协议（水表/热表/气表，2004/2018，无 TCP 透传）、`FE` 前导符、类型/地址过滤、DI `901F`/`810A`/`A017`/`A018`/`A016`、CS 校验 |
| 51 | `ykc` | 云快充 (YKC) | TCP `8768` | 国内主流充电桩接入协议 V1.5/V1.6、`0x68` 帧/奇偶类型/CRC-16/MODBUS 小端、30B 登录/心跳/90B 计费模型/60B 单向监测/158B 交易记录、平台主动下行（`0x12`/`0x34`/`0x36`/`0x56`）与桩自动应答、3 类通用服务端治理页 |
| 52 | `gbt26875` | GB/T 26875.3 | TCP/UDP `7799` | 城市消防远程监控报警传输协议、`@@...##` 帧、`appLen≤1024`、地址校验、`Cmd 0x01~0x06`（含 `0x05` 应答与 `0x06` 否认） |
| 53 | `ipsec` | IPsec | UDP `500`/`4500` / TCP `4500` | RFC 7296/2409/4302/4303/3947/3948/9329/4555/7383/8019/8784/9242/9370：IKEv2（`IKE_SA_INIT`/`IKE_AUTH`/`CREATE_CHILD_SA`/`INFORMATIONAL`）与 IKEv1（主模式+快速模式）、PSK 与可选 PPK（无证书/EAP）、隧道/传输模式、RFC 9329 `IKETCP` 流帧、SKF 分片、MOBIKE、Cookie/Puzzle、多 KE/`ML-KEM-768`/`1024`、完整 ESP/AH 编解码与 ESN 防重放，服务端与客户端均支持多条独立配置 |
| 54 | `radius` | RADIUS | UDP `1812` / `1813` / `3799` | RFC 2865/2866/2869/5176：PAP 多块 XOR、CHAP MD5、`Access-Challenge`、`Message-Authenticator (80)` HMAC-MD5、VSA `26`、Accounting Start/Interim/Stop、CoA/Disconnect、密码与密钥全链路脱敏、3 类通用服务端治理页 |
| 55 | `socks5` | SOCKS5 | TCP `1080` | RFC 1928/1929：`NO AUTH` 与 `USERNAME/PASSWORD`（密码脱敏）、IPv4/域名/IPv6、`CONNECT`/`BIND` 双应答/`UDP ASSOCIATE` 双套接字中继、可选内置 Echo 目标、空闲断线重连、3 类通用服务端治理页 |
| 56 | `ntp` | NTP | UDP `123` | RFC 5905/4330：NTPv3/v4 精确整数时间戳、偏移/延迟计算、Client/Server/对称/广播模式、KoD（`RATE`/`DENY`/`RSTR`）退避、Origin TS 防伪校验与扩展字段解析、3 类通用服务端治理页 |
| 57 | `ldap` | LDAP (LDAPv3) | TCP `389` / LDAPS `636` | RFC 4511/4512/4513/4515：纯 Go ASN.1 BER 编解码、RootDSE、`WhoAmI`、`StartTLS`/LDAPS 自动证书、Simple Bind（`{SSHA256}` 与脱敏）、RFC 4515 过滤器求值与完整 CRUD、空闲断线重连、3 类通用服务端治理页 |
| 58 | `xmpp` | XMPP | TCP `5222` | RFC 6120/6121/7590：XML 流、`STARTTLS` 自动证书、`SASL PLAIN`（脱敏）/`SCRAM-SHA-1`、资源绑定、Roster 推送、Presence、IM 路由、离线消息、Ping/`disco#info`、空闲断线重连、3 类通用服务端治理页 |
| 59 | `nfs` | NFS (NFSv3) | TCP/UDP `2049` | RFC 1813/5531/4506/1833：XDR、ONC RPC v2 分片重组、内置 Mount v3/Portmap v2（可选 `111`）、NFSv3 常用过程、`AUTH_NONE`/`AUTH_SYS`、只读与路径穿越防护、TCP 空闲断线重连、3 类通用服务端治理页 |
| 60 | `quic` | QUIC v1 | UDP `4433` | RFC 9000/9001/9002：基于 Go 标准库 `crypto/tls.QUICConn` 的真实 TLS 1.3 握手、Initial/Handshake/1-RTT 加解密与头部保护（AES-128/256-GCM & ChaCha20）、VarInt、双向流分片重组、`PING`/`PATH_CHALLENGE`、RTT/PTO 重传与自动证书、3 类通用服务端治理页 |

## 已知边界与限制

- **PROFINET-IO 与 EtherCAT 二层帧（EtherType `0x8892` / `0x88A4`）**：已通过纯 Go 动态绑定 Windows Npcap（`wpcap.dll`，零 CGO，兼容非 WinPcap 兼容模式）实现 `profinet-io` 的 L2 `0x8892`（PN-DCP `Identify/Get/Set/Hello`、RT Class 1 循环帧、PTCP 软帧收发）与 `ethercat` 的 L2 `0x88A4` 主从收发；未安装 Npcap 或 Linux/macOS 环境下自动降级提示，不影响 `RT_CLASS_UDP (34962)` 与 `UDP/TCP 34980`。PTCP 硬件级纳秒时间戳仍需支持 PTP 的专用网卡。
- **PROFIBUS-DP 物理层边界**：普通 PC USB-RS485 串口仅稳定支持 `9600/19200 bps`，更高波特率（`1.5M~12M`）与硬件级 `33 Tbit` `t_SYN` 静默间隔需专用 CP 卡（如 CP5612）。
- **CAN / CANopen / DeviceNet 传输边界**：Windows 无原生 `SocketCAN`，三者均复用 Lawicel **SLCAN ASCII 串口适配器**（Classic CAN 2.0A/B，不含 CAN FD 扩展指令）；`devicenet` 中未在公开 Wireshark 源码覆盖的 ODVA Vol.3 细节（`0x03` 扩展属性、Class `0x03` `0x4B/0x4C`、`0x04` Assembly 细节、分片 ACK 状态码与 `0x94` 错误服务）均已在实现与界面明确标明边界。
- **CoAP DTLS（`coaps://` `5684`）与 HART-IP UDP DTLS**：Go 标准库不包含 DTLS，当前未引入第三方 DTLS 依赖（如 `pion/dtls`）；HART-IP 已支持基于 Go 标准库的 TCP/TLS v2。
- **HJ 212 国密非对称签名**：已实现纯 Go GB/T 32907-2016 SM4-CBC 对称加解密并通过官方向量校验；暂不包含 SM2 非对称签名。
- **Oracle TNS/TTC**：二进制 TTC 交互已在内置服务端与客户端之间完成验证，但不等同于官方 `sqlplus` / JDBC Thin 的完整私有协议与全功能 RDBMS。
- **DHCPv4 二层全双工与 UDP 边界**：开启 Npcap L2 后，服务端直接绑定所选网卡收 `BOOTREQUEST` 并将单播（`B=0`/`ciaddr`/`giaddr`）与广播（`B=1`/`DHCPNAK`）应答均经该网卡二层直发，避开 Windows 多网卡/代理 TUN 广播路由与防火墙；未开启或打开失败时回退至用户态 UDP（已开启 `SO_BROADCAST`）。客户端开启 Npcap 二层发包后，`DISCOVER`/`SELECTING`/`INIT-REBOOT`/`DECLINE` 严格发送 `srcIP=0.0.0.0`、`srcMAC=chaddr` 并可接收单播 `OFFER`/`ACK`；关闭时退回用户态 UDP。
- **纯串口协议无 TCP 透传**：`modbus-rtu`、`modbus-ascii`、`iec101`、`profibus-dp`、`can`、`canopen`、`devicenet`、`dlt645`、`cjt188` 按规范仅支持真实/虚拟串口通信（`go.bug.st/serial`），界面不提供传输层协议下拉或 TCP 透传替代。
- **部分国内协议的可选加密扩展**：`JT/T 808` RSA、`GB/T 32960` AES128/RSA、`DL/T 698.45` SM1/SM4 与 `YKC` 3DES 当前未实现，按标准明文帧与校验逻辑运行。
- **IPsec 协议边界**：采用纯 Go 零新增依赖实现 Tier 1 算法集（AES-GCM/CCM/GMAC/CBC/CTR、ChaCha20-Poly1305、3DES/DES/Blowfish/CAST128、HMAC-MD5/SHA1/SHA2、AES-XCBC/CMAC、MODP 768~8192/5114、ECP 224~521、Curve25519、`ML-KEM-768/1024`），仅支持 PSK 与可选 RFC 8784 PPK（不支持 X.509 证书与 EAP；RFC 7427 仅作为边界识别）；传输层专注 UDP `500`/`4500`（RFC 3947/3948）与 TCP `4500`（RFC 9329 `IKETCP`），RFC 4302 AH 已内置完整编解码与单测（不在 UDP/TCP `4500` 封装）。注意：**主模式（Main Mode）与快速模式（Quick Mode）仅存在于 IKEv1**，IKEv2 不存在主模式与快速模式。
- **扩展能力说明**：上述国际/国内新增协议的进阶扩展均已在 Go 协议引擎与单元/E2E 测试中落地；部分高级帧与 TLS/安全选项尚未单独暴露为桌面 UI 表单控件，核心交互面板已全部可用。

## 目录结构

```text
.
├── .github/                  # GitHub Actions CI、PR 与 Issue 模板
├── apps/
│   ├── server/               # Wails 服务端工程 (ProtocolSim-Server.exe)
│   └── client/               # Wails 客户端工程 (ProtocolSim-Client.exe)
├── core/                     # 协议无关核心框架（插件接口、状态机、日志总线、串口公共层、编解码工具、Wails bridge）
├── protocols/
│   ├── all/all.go            # 统一注册 60 个协议并设定显示顺序
│   └── <protocol>/           # 各协议独立实现、配置管理、编解码与测试
├── web/                      # Vue 3 + Element Plus 共用前端源码
├── CONTRIBUTING.md           # 贡献、提交流程与新增协议指南
├── go.mod / go.sum           # Go 模块定义 (Go 1.25+)
└── .gitignore / .gitattributes
```

## 配置文件约定

服务端为每个协议维护独立的 JSON 配置文件，默认保存在服务端可执行文件同级的 `protocolSim/` 目录下（如 `protocolSim/modbus-tcp-server.json`、`protocolSim/iec104-server.json`、`protocolSim/modbus-rtu-server.json`）；首次启动时若目录或配置文件不存在会自动创建并生成默认配置，并支持在界面中保存、重载、打开、另存为与恢复默认。支持文件传输的协议（FTP、TFTP、NFS、HTTP、MMS、IEC104、IEC101、QGDW273）的默认文件目录也统一位于 `protocolSim/` 下（`ftp-files/`、`tftp-files/`、`nfs-files/`、`http-files/`、`mms-files/`、`iec104-files/`、`iec101-files/`、`qgdw273-files/`），需要 TLS 证书的协议（LDAP、XMPP、HTTP/2、QUIC 等）默认证书目录也自动生成于 `protocolSim/<protocol-id>-certs/`。运行时配置文件与数据目录已在 `.gitignore` 中忽略（`*-server.json`、`*-files/`）。

## 服务端通用能力规范（试点中）

除各协议自身的业务标签页外，后续新增与迭代的协议服务端均需提供 **3 类通用能力**（按 TCP / UDP / 纯串口与业务模型差异化实现，不硬套无关字段）：

1. **连接与统计**（公共组件：`core/servergov.go` + `web/src/components/ServerConnStatsPane.vue`）：总收/发帧与字节数、异常/校验错、丢弃帧、注入命中、运行时长、最近报文与清零统计；TCP/WS 类含在线连接、断开、最大连接数与 IP 白名单；UDP 类含活跃对端表；纯串口类展示串口状态与校验/不匹配/广播计数。
2. **服务配置**：独立配置文件与监听/串口参数管理。
3. **仿真 / 异常注入**（公共组件：`core/servergov.go` + `web/src/components/ServerFaultSimPane.vue`）：全局应答延时、禁用命令/功能码、异常注入规则（静默丢包、损坏校验码、截断帧、额外延时、规范错误码、TCP 断开、概率与剩余次数）；数值/点表/仪表/PLC/监测类协议配套自动数据仿真，文件/CLI/SQL/路由类协议仅做异常注入与连接统计。

当前已在 3 个代表协议完成试点打样：`iec104`（TCP）、`sl651`（TCP/UDP 双模）、`dlt645`（纯串口），新开发/升级的 `qgdw273`、`dds`、`dhcp`、`profinet-io`、`ethercat`、`profibus-dp`、`can`、`canopen`、`devicenet`、`ipsec`、`iec101`、`tftp`、`modbus-ascii`、`radius`、`socks5`、`ntp`、`ldap`、`xmpp`、`http2`、`nfs`、`quic`、`ykc` 也已按本规范原生接入；其余旧协议待验收后分批推广。

## 环境要求

- **操作系统**：Windows 10 / 11（自带或自动提示安装 WebView2 运行时）
- **Go**：`1.25+`（见 [go.mod](go.mod)）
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

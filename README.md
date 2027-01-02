# 协议模拟器 (ProtoSim)

运行于 Windows 10 / 11 的桌面多协议模拟器，采用 **Go + Wails v2 + Vue 3 + Element Plus** 开发，提供两个独立可执行文件：

- **服务端模拟器**：`ProtocolSim-Server.exe`（构建产物位于 `apps/server/build/bin/`）
- **客户端模拟器**：`ProtocolSim-Client.exe`（构建产物位于 `apps/client/build/bin/`）

## 支持的协议（110 种）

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
| 61 | `syslog` | Syslog | UDP/TCP `1514` / TLS `6514` | RFC 5424/3164/6587/5425：纯单向日志流（零虚假 ACK）、Octet-Counting 与 Non-Transparent 双分帧与 Method Change、SD 转义、UTF-8 BOM、自动证书 TLS 1.2+、优先队列重连与 3 类通用服务端治理页 |
| 62 | `vnc` | VNC (RFB) | TCP `5900` | RFC 6143（RFB 3.3/3.7/3.8）：None 与 VNC Auth（`bits.Reverse8` DES）、Raw/CopyRect/RRE/Hextile/ZRLE（连接级 zlib 流）/`DesktopSize (-223)`、实时 `<canvas>` 预览与键鼠剪贴板、3 类通用服务端治理页 |
| 63 | `iccp` | ICCP (TASE.2) | TCP `102` / TLS `3782` | IEC 60870-6（TASE.2 over MMS/OSI）：严格 IEC 2014 线格式（含兼容开关）、BLT、Conformance Blocks 1/2/4/5（全 20 种 `Data_*`、DSTS RBE/周期推送、`Info_Mess`、Direct/SBO/Tag）、可选 TLS/mTLS 自动证书与 3 类通用服务端治理页 |
| 64 | `rtmp` | RTMP | TCP `1935` / RTMPS `1936` | Adobe RTMP 1.0 / AMF0：C0/C1/C2 握手、Chunk `fmt 0/1/2/3` 与 ETS、控制消息、OBS/FFmpeg 兼容推拉中继（`releaseStream`/`FCPublish`/`@setDataFrame`）、无推流 H.264 `I_PCM`+`P_Skip` 合成流回退与 3 类通用服务端治理页 |
| 65 | `rtsp` | RTSP / RTP / RTCP | TCP `8554` / RTSPS `8322` | RFC 2326/3550/3551/6184/8866：RTSP 1.0 全 11 方法、Digest 2069/2617、TCP `$ 0x24` 交错与 UDP 偶奇端口对、H.264 Single/STAP-A/FU-A + G.711 PCMU/PCMA、双向 RTCP SR/RR/SDES/BYE/APP、推拉中继、合成流回退与 `.h264`/`.wav` 导出、3 类通用服务端治理页 |
| 66 | `rdp` | RDP | TCP `3389` (TLS) | MS-RDPBCGR：`PROTOCOL_SSL` 自动证书、TPKT/X.224/MCS/GCC、`STATUS_VALID_CLIENT` 20B 免授权、方向严格能力集、Uncompressed `32bpp` BGRX `64×32` bottom-up Bitmap Fast-Path、键鼠输入与 `<canvas>` 实时桌面预览、3 类通用服务端治理页 |
| 67 | `beckhoff-ads` | Beckhoff ADS | TCP `48898` | TwinCAT AMS/ADS：AMS/TCP 6B + AMS Header 32B LE、`Cmd 1..9`、`%I/%Q/%M/%MX` 映像、符号句柄与浏览、SumUp 批量读写、异步 `DeviceNotification` 与波形仿真、3 类通用服务端治理页 |
| 68 | `onvif` | ONVIF | HTTP `8080` / HTTPS `8443` / UDP `3702` | ONVIF Profile S/T 核心：SOAP 1.2、WS-Security `PasswordDigest`（防重放与脱敏）、WS-Discovery、Device/Media/PTZ/Events 21 个 Action、抓拍与 RTSP `8554` 联动、自动证书、3 类通用服务端治理页 |
| 69 | `moxa-nport` | Moxa NPort (RealCOM) | TCP `950` / Cmd `966` | Moxa RealCOM / ASPP（`npreal2`）：双通道 Data+Command、虚拟回环或物理串口桥接、全量 ASPP 命令、`DTR/RTS` 与 MSR `NOTIFY 0x26`、`POLLING/ALIVE`、3 类通用服务端治理页 |
| 70 | `s7-plus` | S7-PLUS (S7commPlus) | TCP `102` | 西门子 S7-1200/1500 `0x72` V1/V2 明文 OMS+：TPKT/COTP、大端 7-bit VLQ、`CreateObject`/`Explore`/`GetMultiVariables`/`SetMultiVariables`/`SetVariable`/`GetLink`/序列控制/`Notification 0x33`（V3 帧头识别并显式拒绝）、3 类通用服务端治理页 |
| 71 | `pcworx` | PCWorx | TCP `1962` | Phoenix Contact PCWorx：公开核实的 `pcworx-info.nse` `Init1`/`Init2` 握手与设备信息查询子集（PLC Type/Model/Firmware）、3 类通用服务端治理页 |
| 72 | `proconos` | ProConOS | TCP `20547` | KW-Software / Phoenix Contact ProConOS：公开核实的 `proconos-info.nse` 设备信息查询子集（Runtime/PLC Type/Project/Boot/Source）、3 类通用服务端治理页 |
| 73 | `crimson-v3` | Crimson V3 | TCP `789` | Red Lion Crimson V3：公开核实的 `cr3-fingerprint.nse` 厂商与型号探测子集、3 类通用服务端治理页 |
| 74 | `smtp` | SMTP | TCP `25`（明文，无 TLS） | RFC 5321/5322/4954/4616：`HELO`/`EHLO`/`AUTH PLAIN`/`LOGIN`（脱敏）、`MAIL`/`RCPT`/`DATA` 点转义、RFC 2047/MIME、共享内存邮箱（与 POP3/IMAP 互通）、3 类通用服务端治理页 |
| 75 | `pop3` | POP3 | TCP `110`（明文，无 TLS） | RFC 1939/2449：3 状态机、`USER`/`PASS`（脱敏）/`APOP`、`CAPA`、`STAT`/`LIST`/`UIDL`/`RETR`/`TOP`/`DELE`/`RSET`/`QUIT`（仅 `QUIT` 提交删除）、独占锁与共享邮箱、3 类通用服务端治理页 |
| 76 | `imap` | IMAP | TCP `143`（明文，无 TLS） | RFC 3501/2177：IMAP4rev1 4 状态机、带 tag/引号/字面量 `{N}`、`LIST %/*`/Modified UTF-7、`SELECT`/`EXAMINE`/`STATUS`/`APPEND`/`FETCH`（含 `BODYSTRUCTURE` 与 `BODY[section]`）/`SEARCH`/`STORE`/`COPY`/`MOVE`/`EXPUNGE`/`IDLE` 实时推送与共享邮箱、3 类通用服务端治理页 |
| 77 | `sqlserver` | SQL Server (TDS) | TCP `1433`（明文 `ENCRYPT_NOT_SUP`） | MS-TDS 7.4：8B 包头与多包重组、`PRELOGIN`/`LOGIN7` 密码混淆脱敏、`SQL_BATCH`/`RPC sp_executesql`/`ATTENTION`、`TABULAR_RESULT` Token、轻量化内存 SQL 引擎、3 类通用服务端治理页 |
| 78 | `h323` | H.323 | Q.931 TCP `1720` / RAS UDP `1719` | ITU-T H.323：X.691 Aligned PER 位级编解码、H.225.0 RAS (`GRQ/RRQ/URQ/ARQ/DRQ`)、TPKT/Q.931+H.225 呼叫流程、H.245 (`TCS/MSD/OLC/CLC/EndSession`) 与可选 `core/rtp` G.711 RTP/RTCP、3 类通用服务端治理页 |
| 79 | `iec103` | IEC103 | TCP `2404` / 串口 `9600 8E1` | IEC 60870-5-103（DL/T 667-1999）：标准串口 FT 1.2 非平衡式与工程常用 FT 1.2 over TCP 双模（非 104 APCI）、`ACD`/`FCB`/`FCV`、专用 `FUN`/`INF` ASDU `1..11`/`20`/`21` 与故障录波扰动传输 `23..31`、3 类通用服务端治理页 |
| 80 | `dns` | DNS | UDP/TCP `53` / 可选 DoT `853` | RFC 1035/3596/6891/7858：权威区域管理、A/AAAA/CNAME/NS/SOA/PTR/MX/TXT/SRV、通配符、压缩指针与环路防护、EDNS0 OPT、TC 截断与 TCP 回退、自动证书 DoT、3 类通用服务端治理页 |
| 81 | `redis` | Redis | TCP `6379` | RESP2/RESP3 全 15 种类型与内联命令、`HELLO 2/3`、`AUTH` 脱敏、管道化与分片重组、DB 0..15 与主动/惰性 TTL、String/Hash/List/Set/ZSet、Pub/Sub 实时推送、3 类通用服务端治理页 |
| 82 | `memcached` | Memcached | TCP/UDP `11211` | ASCII 文本 / Binary 24B 自动识别、8B UDP 头与分片重组、CAS、TTL、`incr`/`decr`/`append`/`prepend`/`touch`/`gat`/`gats`、Quiet 静默操作、`stats`/`flush_all`、3 类通用服务端治理页 |
| 83 | `stomp` | STOMP | TCP `61613` | STOMP 1.0/1.1/1.2：头部转义、含 NUL 安全 `content-length`、EOL 心跳、队列/主题、ACK/NACK/DLQ、事务、`RECEIPT`、`passcode` 脱敏、3 类通用服务端治理页 |
| 84 | `osdp` | OSDP | 纯串口 `9600 8N1` | SIA OSDP v2.2 (IEC 60839-11-5) 纯串口门禁协议（无 TCP 透传）、CRC-16(`0x1D0F`)/8 位校验、AES-128 安全信道（`SCBK-D`/`KEYSET`/`SCS_15..18`）、`RAW`/`KEYPAD`/I/O/LED/蜂鸣器/文本、3 类通用服务端治理页 |
| 85 | `mbus` | M-Bus | 串口 `2400 8E1` / TCP `10001` | EN 13757-2/-3 仪表总线双模、FT 1.2 帧、主/二级地址与 `0xF` 通配选择、DIF/DIFE 与 VIF/VIFE 编解码、多表模拟与故障注入、3 类通用服务端治理页 |
| 86 | `rdns` | rDNS | UDP/TCP `53` | 独立反向域名解析（RFC 1035 §3.5 / 2317 / 3596）：IPv4 `in-addr.arpa` / IPv6 `ip6.arpa` 半字节反转、无类 CIDR CNAME 委派、嵌入式正向表与 FCrDNS 校验、批量 IP 段反查、3 类通用服务端治理页 |
| 87 | `goose` | GOOSE (IEC 61850) | L2 `0x88B8` / 可选 UDP 仿真 `10288` | IEC 61850-8-1 发布/订阅、802.1Q VLAN、ASN.1 BER `goosePdu` 全类型 `allData`、`T1→T0` 指数重发、`stNum`/`sqNum`/TTL/`confRev`/`simulation` 监测、3 类通用服务端治理页 |
| 88 | `sv` | SV (IEC 61850) | L2 `0x88BA` / 可选 UDP 仿真 `10289` | IEC 61850-9-2LE 采样值、802.1Q VLAN、ASN.1 BER `savPdu`（`noASDU=1/8`）、64B `PhsMeas1`、50/60Hz 三相波形与 Quality 注入、RMS/相角与丢点/失步诊断、3 类通用服务端治理页 |
| 89 | `c37118` | IEEE C37.118 | TCP `4712` / UDP `4713` | IEEE C37.118.2-2011 同步相量 (PMU/PDC)：CRC-16-CCITT、`CFG-1/2/3`/`HDR`/`CMD`/Data（float32/int16 极坐标与直角坐标）、实时正弦相量推流与 `STAT` 异常注入、3 类通用服务端治理页 |
| 90 | `doip` | DoIP / UDS | TCP/UDP `13400`（可选 TLS `0x03`） | ISO 13400-2 8B 报头/车辆发现/路由激活/存活检查 + 多 ECU ISO 14229-1 UDS 全流程（`0x10/0x11/0x14/0x19/0x22/0x27` 脱敏/`0x2E/0x31/0x34-36-37/0x3E/0x85/0x7F`）、S3 回退、3 类通用服务端治理页 |
| 91 | `someip` | SOME/IP | TCP/UDP `30490` | AUTOSAR 车载以太网 SOA / SOME/IP-SD 服务发现：16B 大端报头、严格 TCP 分帧、`Find`/`Offer`/`Subscribe`/`Notification`、RPC 与 `0x00..0x0A` 返回码、TP 报头编解码、3 类通用服务端治理页 |
| 92 | `jtt1078` | JT/T 1078 | TCP/UDP `10780` | 道路运输车辆实时音视频流媒体 JT/T 1078-2016：`0x30316364` 帧头与表 19 变长包头（30/26/18B）、`≤950B` 分包重组、H.264/G.711/透传、合成流回退与 `.h264`/`.wav` 导出、3 类通用服务端治理页 |
| 93 | `jtt809` | JT/T 809 | TCP `8090` | 道路运输平台级联 JT/T 809-2011/2019：`0x5B..0x5D` 转义与 CRC-16-CCITT、可选 `M1/IA1/IC1` 流加密、登录口令脱敏、动态注册/定位/报警/查岗与可选从链路、3 类通用服务端治理页 |
| 94 | `postgresql` | PostgreSQL | TCP `5432`（明文） | PostgreSQL v3 线协议核心子集：`SSLRequest→'N'`、`trust`/`cleartext`/`md5` 脱敏、简单查询 `Q` 与扩展查询 `P/B/D/E/S/C`、`CancelRequest`、内存 SQL 与事务 `I/T/E`、3 类通用服务端治理页 |
| 95 | `mysql` | MySQL | TCP `3306`（明文） | MySQL Wire v10 核心子集（不宣告 `CLIENT_SSL`）：`HandshakeV10`/`Response41`、`mysql_native_password` SHA-1 脱敏/`AuthSwitchRequest`、Text/Binary Resultset、内存 SQL/事务与预处理语句、3 类通用服务端治理页 |
| 96 | `kafka` | Kafka | TCP `9092`（明文） | Apache Kafka 二进制线协议核心子集：单节点内存 Broker、12 个核心 API（含 `ApiVersions v3` flexible / Header v0）、`RecordBatch v2` + Castagnoli CRC-32C、消费组偏移管理、3 类通用服务端治理页 |
| 97 | `smb` | SMB2/3 | TCP `445`（明文） | MS-SMB2 (2.0.2–3.1.1) 纯明文文件共享核心子集：4B NetBIOS/64B 头、`NextCommand` 复合链、Guest 与纯 Go NTLMv2（RFC 1320 MD4，凭据脱敏）、`ECHO (0x0D)`/目录文件读写与路径穿越防护、3 类通用服务端治理页 |
| 98 | `iec102` | IEC102 | TCP `2404` / 串口 `9600 8E1` | IEC 60870-5-102（DL/T 719-2000）电能量累计量规约双模（FT 1.2，非 104 APCI）：2B 链路/公共地址、`RAD`、`CP40Time2a`/`CP56Time2b`、`M_IT_*`、`C_RD/SP/TI/CI_* (100..123)` 与扩展 `128` 对时、`ACD=1` 多帧续传、3 类通用服务端治理页 |
| 99 | `ptp` | PTP (IEEE 1588v2) | UDP `319` / `320` | IEEE 1588-2008/2019 PTPv2：34B 通用头、10B 48 位时间戳、1/2-step `Sync`+`Follow_Up`、E2E `Delay_Req/Resp`、P2P `Pdelay`、`Announce` 与简化 BMCA、可选 IPv4 组播 `224.0.1.129`（仅软件时间戳）、3 类通用服务端治理页 |
| 100 | `vda5050` | VDA 5050 | TCP `1883`（明文） | AGV/AMR 车队调度协议（v2.0.0/v2.1.0，JSON over MQTT 3.1.1）：内置 Broker+主控调度与车辆模拟器、`LWT CONNECTIONBROKEN`、`order`/`instantActions`/`state`/`visualization`/`factsheet`、口令脱敏、3 类通用服务端治理页 |
| 101 | `netflow` | NetFlow / IPFIX / sFlow | UDP `2055` / `4739` / `6343`（+ IPFIX TCP `4739`） | 统一网络流遥测：NetFlow v9 (RFC 3954)、IPFIX (RFC 7011，含企业 IE 与模板撤回)、sFlow v5 (XDR 原始包头与接口计数器)、动态模板缓存、Top Talkers、缺失模板与跳号检测、3 类通用服务端治理页 |
| 102 | `diameter` | Diameter | TCP `3868`（明文） | RFC 6733 / RFC 8506 AAA 与在线计费：20B 报头与 4B 对齐 AVP（含 Vendor/Grouped）、`CER/CEA`/`DWR/DWA`/`DPR/DPA`/`AAR/AAA`（`User-Password` 脱敏）/`CCR/CCA` 配额计费/`STR/STA`/`ASR/ASA`、3 类通用服务端治理页 |
| 103 | `mongodb` | MongoDB | TCP `27017`（明文） | MongoDB 线协议核心子集：纯 Go BSON 1.1、`OP_MSG` (kind 0/1, CRC-32C Castagnoli LE)、旧版 `OP_QUERY` `isMaster`/`hello`→`OP_REPLY`、内存文档库 CRUD 与游标 `getMore`、3 类通用服务端治理页 |
| 104 | `gbt28181` | GB/T 28181 | UDP/TCP `5060`（明文） | 公共安全视频监控联网协议 GB/T 28181-2016/2022：401 MD5 Digest 脱敏、MANSCDP XML 心跳/分片目录/状态/报警、PTZ 8B 校验、`INVITE` (`y=`/`f=`/`a=setup`)、MPEG-PS/RTP `PT=96`（RFC 4571）与合成流回退、3 类通用服务端治理页 |
| 105 | `mdns` | mDNS | UDP `5353` | RFC 6762 / DNS-SD RFC 6763：`.local.` 域、QU/Cache-Flush 位（`0x8000`）、`ID=0`/`AA=1`、主动通告与 `TTL=0` Goodbye、`_services._dns-sd._udp.local.` 服务发现、可选组播 `224.0.0.251`/回环单播、3 类通用服务端治理页 |
| 106 | `nats` | NATS | TCP `4222`（明文） | NATS 核心文本协议：`INFO`/`CONNECT`（脱敏）/`PUB`/`HPUB`/`SUB`/`UNSUB`/`MSG`/`HMSG`/`PING`/`PONG`/`+OK`/`-ERR`、`*` 与 `>` 通配符、队列组轮询、`_INBOX` 请求-应答（含 `503`）、3 类通用服务端治理页 |
| 107 | `bfd` | BFD | UDP `3784` / `3785` / `4784` | RFC 5880/5881/5883：24B 控制报文、4 态 FSM 三次握手、Poll/Final 参数协商、检测超时 `Diag=1`、多会话鉴别符解复用、Echo 回环与 Simple Password 脱敏、3 类通用服务端治理页 |
| 108 | `nmea` | NMEA 0183 / AIS | TCP/UDP `10110` / 串口 `4800`/`38400 8N1` | 航海/GPS 协议：`$`/`!` 帧定界与 XOR 校验、`GGA/RMC/GSA/GSV/VTG/GLL/ZDA/HDT`、`!AIVDM`/`!AIVDO` 6-bit 装甲编解码与多片重组（Type `1/2/3/5/18/24`）、3 类通用服务端治理页 |
| 109 | `dali2` | DALI-2 | TCP `50200` / 串口 `9600 8N1` | IEC 62386-101/-102/-103 智能照明控制总线逻辑帧网关：DAPC/组播/场景/查询、严格 100ms 发两次规则、24 位二分搜索编址、Part 103 24-bit 帧、3 类通用服务端治理页 |
| 110 | `zeromq` | ZeroMQ (ZMTP 3.0) | TCP `5555`（明文） | RFC 23/37 (`NULL` 明文机制)：64B Greeting、`READY` 元数据校验、短/长帧与 `MORE` 多帧、`REQ/REP`、`PUB/SUB` 前缀过滤与引用计数、`PUSH/PULL`、`PAIR`、可选 `PING/PONG`、3 类通用服务端治理页 |

## 目录结构

```text
.
├── .github/                  # GitHub Actions CI、PR 与 Issue 模板
├── apps/
│   ├── server/               # Wails 服务端工程 (ProtocolSim-Server.exe)
│   └── client/               # Wails 客户端工程 (ProtocolSim-Client.exe)
├── core/                     # 协议无关核心框架（插件接口、状态机、日志总线、串口公共层、编解码工具、Wails bridge）
├── protocols/
│   ├── all/all.go            # 统一注册 110 个协议并设定显示顺序
│   └── <protocol>/           # 各协议独立实现、配置管理、编解码与测试
├── web/                      # Vue 3 + Element Plus 共用前端源码
├── CONTRIBUTING.md           # 贡献、提交流程与新增协议指南
├── go.mod / go.sum           # Go 模块定义 (Go 1.25+)
└── .gitignore / .gitattributes
```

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

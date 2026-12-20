# 局域网 mDNS 自动发现 + QUIC / P2P 端到端加密同步调研与实施方案

本文档调研并给出 **Private Vault** 实施「零服务器局域网 mDNS 自动发现 + QUIC/P2P 端到端加密同步」的技术选型、密码学握手协议、多路复用同步线协议与工程落地路线。

设计严格对齐现有架构约束（见 [ARCHITECTURE.md](file:///home/zkz098/projects/new-project/docs/ARCHITECTURE.md) 与 [warden.toml](file:///home/zkz098/projects/new-project/warden.toml)）：
- **100% 纯 Rust / `forbid_unsafe = true`**：不引入 C 库（如 Avahi/Bonjour/OpenSSL），全平台（Linux / Windows / macOS / Android NDK `aarch64-linux-android`）无痛交叉编译。
- **分层 DAG 合规**：位于 `services` 层（仅依赖 `vault-crypto` 与 `vault-store`，可作为 `vault-sync` 子模块或独立 `vault-p2p` crate）。
- **零明文落盘与零知识元数据隐私**：局域网广播不泄露保管库名称/设备明文，传输全程复用 `MetaLogKey` 与密文块 `ChunkStore`，本地状态复用 `Loro CRDT` 与 `SYNC_PEER_CURSOR_TABLE`。

---

## 1. Crate 与协议栈选型对比

### 1.1 mDNS 服务发现

| 方案 | 纯 Rust / 零 C 依赖 | 跨平台桌面 | Android 适配要点 | 结论 |
| --- | --- | --- | --- | --- |
| **`mdns-sd`** | 是（基于 `socket2` + 内部线程） | Linux / Windows / macOS 开箱即用 | 需在 Kotlin 侧获取 `WifiManager.MulticastLock` 并在 `AndroidManifest.xml` 声明 `CHANGE_WIFI_MULTICAST_STATE`；或通过 UniFFI 回调桥接系统 `NsdManager` | **推荐**（桌面端零依赖直接可用；Android 可由 Kotlin `NsdManager` 发现后把 `(ip, port, txt)` 传给 Rust） |
| `zeroconf` / `astro-dnssd` | 否（绑定 Avahi / Bonjour C API） | 依赖系统守护进程 | Android NDK 链接困难 | 不选（违反纯 Rust / 无 C 依赖原则） |

### 1.2 QUIC / P2P 传输层

| 方案 | 协议特性 | 纯 Rust / 安全性 | 适用场景 | 结论 |
| --- | --- | --- | --- | --- |
| **`quinn` + `rustls` (`ring`) + `rcgen`** | 标准 IETF QUIC（RFC 9000），TLS 1.3 内建加密、单连接多路并发流（无队头阻塞）、内置流量控制与连接迁移 | 纯安全 Rust；Workspace 已有 `tokio` 异步运行时 | 局域网直连（mDNS 已知局域网 IP + 端口），包体轻量（增量编译约 15–20 个 crate） | **推荐（Phase 1 局域网直连首选）** |
| `iroh` | 基于 `quinn` + Relay 中继 + ICE/UDP 打洞 | 纯 Rust，但引入大量分布式网络/Relay/DHT 依赖 | 跨公网 NAT 穿透（无公网 IP 的远程设备直连） | **Phase 2 可选扩展**（若后续需要跨公网直连再引入） |

> **关键结论**：局域网同网段场景下无需公网 STUN/TURN 中继，**`mdns-sd` + `quinn` (`rustls`)** 是依赖最精简、可控性最高、最契合 `cargo-warden` 的技术组合。

---

## 2. 隐私保护的 mDNS 服务发现协议

在公共 Wi-Fi（咖啡馆、公司内网）下直接广播明文保管库名或用户名会暴露隐私，因此采用**盲化保管库标签（Blind Vault Tag）**：

1. **服务类型**：`_privatevault._udp.local.`
2. **实例名称**：`<ephemeral_node_id_8hex>`（每次启动随机生成，不暴露主机名或设备序列号）。
3. **盲化标签派生**（基于已有公开随机 `vault_id: [u8; 16]`）：
   ```text
   vault_tag = BLAKE3::derive_key("private-vault.v1.mdns-vault-tag", &vault_id)[0..8]
   ```
   - 只有本地也持有同一 `vault_id` 的已克隆设备能本地计算出相同的 `vault_tag` 并自动匹配；
   - 局域网旁观者只能看到 16 位十六进制匿名哈希，无法关联设备身份或保管库数量（也可进一步加入按分钟轮换的 HMAC 时间盐 `BLAKE3(MetaLogKey, unix_minute || vault_id)[..8]`，连同网段长期追踪一并防止）。
4. **TXT 记录字段**（精简至 < 200 字节，单 UDP 包可容纳）：
   - `v=1`：P2P 同步协议版本
   - `tag=<16hex>`：盲化保管库匹配标签
   - `peer=<32hex>`：本端 `device_id`（对应 `SYNC_PEER_CURSOR_TABLE` 中的键）
   - `caps=crdt,sparse`：能力位（支持 Loro CRDT 与按需稀疏拉取）
5. **Android 协同发现**：
   - Android 9+ 后台/熄屏下系统可能抑制原生 UDP 组播；推荐在 Kotlin 侧使用 `NsdManager` 注册/发现 `_privatevault._udp.` 并持有 `WifiManager.MulticastLock`（仅在同步界面打开或主动触发局域网发现时开启，退出即释放）。

---

## 3. 零知识双向认证与端到端加密握手

虽然 QUIC 基于 TLS 1.3 提供了前向安全信道，但局域网设备没有 CA 证书体系，必须防止局域网中间人（MITM）伪造服务端或诱导客户端泄漏增量日志。

### 3.1 密钥派生（复用 `vault-crypto` 域分离体系）

从同一保管库 `VMK` 派生的 `MetaLogKey`（见 [ARCHITECTURE.md](file:///home/zkz098/projects/new-project/docs/ARCHITECTURE.md) 第 2 节）再派生局域网 P2P 认证密钥：

```text
P2pAuthKey = BLAKE3::derive_key("private-vault.v1.p2p-auth", MetaLogKey.as_bytes())
```

### 3.2 双向认证流程（TLS 1.3 + Channel-Bound Challenge）

1. **传输层**：两端各自在内存中用 `rcgen` 生成**一次性自签名 Ed25519 TLS 1.3 证书**（证书主体无任何真实信息），连接建立时通过 `rustls` 跳过 CA 链校验（但提取对方证书指纹 `peer_cert_sha256` 与 TLS 1.3 密钥导出器绑定值）。
   - 更优做法：用 `rustls` Exporter（`tls_session.export_keying_material(..., b"pv-p2p-v1", ...)`）提取 32 字节 **会话绑定令牌 `tls_binding`**，彻底绑定本次 TLS 握手，杜绝跨会话中继攻击。
2. **应用层双向质询应答**（QUIC 控制流第 0 条双向流）：
   - 发起方 A 发送 `AuthHello { vault_id, device_id_a, nonce_a[32], proof_a[32] }`：
     ```text
     proof_a = BLAKE3::keyed_hash(&P2pAuthKey, "A" || vault_id || tls_binding || nonce_a)
     ```
   - 接收方 B 校验 `vault_id` 一致且 `proof_a` 匹配（常量时间比较）；若失败立即以 QUIC Application Error `0x401` 断开。
   - 接收方 B 回复 `AuthAck { device_id_b, nonce_b[32], proof_b[32] }`：
     ```text
     proof_b = BLAKE3::keyed_hash(&P2pAuthKey, "B" || vault_id || tls_binding || nonce_a || nonce_b)
     ```
   - A 校验 `proof_b` 后，双方完成基于 `MetaLogKey` 的**双向零知识身份认证**。

### 3.3 首次跨设备扫码配对（未克隆新设备场景）

当新设备尚未拥有 `vault_id` 与 `VMK` 时（替代云端 `clone_remote_vault`）：
- 已有设备开启临时配对码（与现有 `lan_drop_server.rs` 一致的二维码方案）：编码 `(ip, port, peer_cert_fingerprint, one_time_pairing_secret)`；
- 新设备扫码直连后，发起方先校验主密码/恢复密钥，或通过加密隧道直接传输 `vault.header` + 加密 `CRDT` 全量快照与加密块。

---

## 4. QUIC 多路复用同步线协议

相比基于 OpenDAL 对象存储的"列出目录 + 逐个 GET/PUT"，QUIC 可在单个连接上并发开启多条双向/单向流（帧格式采用 `u32_be length || postcard(Frame)`）：

### 4.1 控制流（Stream 0，双向可靠流）

1. **游标与状态交换（`SyncDigest`）**：
   - 双方发送本端已记录的所有 `(peer_device_id, last_applied_seq)`（来自 `SYNC_PEER_CURSOR_TABLE`）以及本端 `local_seq`。
   - 双方分别计算对方缺失的增量日志范围 `(peer_id, peer_cursor + 1 ..= local_seq)`。
2. **加密增量日志交换（`LogBatch`）**：
   - 直接推送加密后的 `CryptoLog` 帧（与 `meta/logs/<device_id>/<seq>.enc` 完全同构，已由 `MetaLogKey` 认证加密）。
   - 双方接收后解密并合入本地 `Loro CRDT` 容器，更新 `files` / `albums` / `album_members` / `file_annotations` / `trashed_files` 投影及 `SYNC_PEER_CURSOR_TABLE`。
3. **块清单比对（`ChunkInventory`）**：
   - 依据 CRDT 合并后产生的本地缺失密文块列表（在 `SyncMode::OnDemand` 稀疏模式下仅请求缩略图/预览块，完整模式下请求全部缺失块）：
   - 发送 `WantChunks { chunk_ids: Vec<[u8; 32]> }`（每批最多 256 个 ID）。

### 4.2 数据流（Parallel Chunk Streams，多条并发流）

- 发送端按 `WantChunks` 并发开启 `N`（默认 4）条单向流发送密文块：
  - 帧格式：`chunk_id[32] || ciphertext_len[u32_be] || ciphertext_bytes`；
  - 接收端收到后用 `keys.compute_chunk_id(&ciphertext)` 校验是否严格等于 `chunk_id`（防止静默损坏），通过后原子写入本地 `ChunkStore`；
  - 因为只传输密文块本身，**发送端与接收端在传输过程中无需逐块解密再重加密**，可跑满千兆/Wi-Fi 6 局域网带宽且零内存膨胀。

### 4.3 冲突解决与幂等性

- 由于双方直接复用现有 `Loro CRDT` 增量日志格式与 `ChunkStore` 内容寻址块，**云端同步（OpenDAL）与局域网 QUIC P2P 同步完全互通且可混用**：
  - 设备 A 与设备 B 在飞机上离线用 P2P 局域网直连同步后，回到家再连 S3/WebDAV，云端只会增量补齐尚未推送的 `seq` 日志与密文块，零重复、零冲突。

---

## 5. 分阶段实施路线图

| 阶段 | 目标与改动范围 | 关键交付物 |
| --- | --- | --- |
| **Phase 1：纯 Rust 局域网引擎** | 在 `crates/vault-sync`（或 `crates/vault-p2p` `services` 层）新增 `quinn` + `rustls` + `rcgen` + `mdns-sd` 模块 | 1. `P2pAdvertiser` / `P2pBrowser`（盲化标签发现）<br>2. `QuicSyncServer` / `QuicSyncClient`（TLS Binding + `P2pAuthKey` 双向质询）<br>3. 127.0.0.1 双机并发 CRDT + Chunk 同步集成测试 |
| **Phase 2：桌面端与 CLI 接入** | `crates/vault-desktop` + `crates/vault-cli` | 1. CLI `vault-cli p2p listen` / `vault-cli p2p sync <addr>`<br>2. 桌面端 `SyncModal` 新增「局域网 P2P 附近设备」标签页，自动列出同保管库在线设备并支持一键直连同步与稀疏按需拉取 |
| **Phase 3：Android 端接入** | `crates/vault-mobile-ffi` + `android/` | 1. Kotlin `NsdManager` + `MulticastLock` 发现并传入 `peer_addr` 给 UniFFI<br>2. Android `SyncDialog` 支持直接点击局域网内的桌面端进行毫秒级双向同步 |
| **Phase 4：跨网段 NAT 穿透（可选）** | 评估引入 `iroh` 或自建极简 UDP Relay | 在不同 Wi-Fi / 蜂窝网络下实现无中心化直连同步 |

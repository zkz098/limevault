# LimeVault Packfile 机制调研与架构设计评估

本文档调研在完成**动态分块（Dynamic Chunking：256 KiB → 1–4 MiB）**及**远端已知块缓存（`remote_known_chunks_v1:` + HEAD 消除）**之后，针对大量小文件、缩略图（320px thumbnail）与预览图（1600px preview）引入 **Packfile（打包存储）机制** 的可行性、架构方案对比、密码学设计及经济性模型。

---

## 1. 背景与待解决的剩余痛点

动态分块与 `remote_known_chunks_v1:` 消除了大文件的过度分片和增量同步时的冗余 `HEAD`/`stat` 请求，但针对 **< 256 KiB 的小负载** 仍存在结构性瓶颈：

1. **小对象数量爆炸（高分辨率照片库尤为明显）**
   - 一张照片通常同时产生 3 个独立对象：原图 + `media.thumbnail`（通常 8–30 KiB）+ `media.preview`（通常 80–250 KiB）。
   - 对于 100,000 张照片的相册库，即便每张原图控制在 1 个 chunk，远端对象数仍达到 **20 万～30 万个**。
2. **S3 / 对象存储的请求与最小计费惩罚**
   - **Class A/B 请求数**：首次全库上传、全新设备 `clone_from_remote` 拉取（特别是 `SyncMode::OnDemand` 下拉取 10 万张缩略图需 10 万次 `GET`），以及 `gc_remote_orphan_chunks` 遍历 `chunks/`（`LIST` 按每 1,000 个对象计费）仍受对象总数量支配。
   - **冷存储最小对象计费（Minimum Object Size Charge）**：AWS S3 Standard-IA / Glacier Instant Retrieval 对不足 128 KiB 的对象仍按 **128 KiB** 计费。10 万个 20 KiB 缩略图实际容量仅 ~2 GiB，但在 S3 IA/Glacier IR 下按 **12.8 GiB** 计费（放大 6.4 倍）。
3. **跨平台首次同步延迟（RTT 放大）**
   - 即使并发度为 12（桌面端）或 6（移动端），逐个下载 10,000 个小缩略图仍需约 830–1,660 轮网络 RTT，在跨洲际对象存储或高延迟 WebDAV 上体感卡顿明显。

---

## 2. 三种设计方案对比

| 维度 | 方案 A：仅同步层远端 Packfile（推荐） | 方案 B：本地 + 远端统一 Packfile（Restic/Kopia 模式） | 方案 C：仅缩略图/预览打包（MVP 子集） |
| :--- | :--- | :--- | :--- |
| **本地 `ChunkStore` 形态** | 保持每 chunk 独立文件 | 改为本地 Pack + 本地偏移索引 | 保持每 chunk 独立文件 |
| **零落盘流式播放影响** | **零影响**（`EncryptedRangeServer` / `FileStreamReader` 零改动） | 需重构 `CasFileChunkSource` 与本地碎片整理 | **零影响** |
| **LAN P2P 同步影响** | **零影响**（`P2pFrame::ChunkData` 仍按 chunk 直传） | 需同步改造 P2P 协议或解包转发 | **零影响** |
| **远端读取方式** | OpenDAL HTTP `Range` GET (`op.read_with(path).range(offset..end)`) | 同左 | 整包下载（`OnDemand` 下命中率接近 100%） |
| **解决 S3 小文件对象数** | **彻底解决**（覆盖小原图 + 缩略图 + 预览 + 小文档） | **彻底解决**（并额外减少本地 inode 数） | **部分解决**（缩减 ~50–66% 对象数，不覆盖小原图/笔记） |
| **实现复杂度与风险** | 中等（局部在 `vault-sync` + 少量 CRDT 映射表） | 高（涉及 `vault-store` CAS 事务与本地 GC） | 低（可视为方案 A 的第一阶段） |

### 结论建议
- **长期目标架构采用方案 A（仅同步层远端 Packfile）**，并可按 **方案 C（Hot Pack：缩略图优先打包）→ 方案 A（全量小块冷热分离打包）** 分阶段演进。
- 原因：LimeVault 的本地 `ChunkStore` 需要配合 `EncryptedRangeServer`（回环 Range 视频流）和 Android `FileStreamReader` 做极低延迟随机解密，且移动端并发受限；保持本地 CAS 的简洁性、把打包/解包复杂度封装在 `vault-sync` 层，工程风险最低且完全兼容已有本地库与 P2P 协议。

---

## 3. 方案 A 在 LimeVault 中的详细协议设计

### 3.1 打包阈值与目标包大小
- **入包条件**：密文 chunk 大小 `<= 512 KiB`（对应明文通常在 `<= 512 KiB`，涵盖全部缩略图、预览图、文本文档、音频小封面、小图片以及大文件的尾部残余块）。
  - 大块（`MEDIUM_CHUNK_SIZE = 1 MiB`、`LARGE_CHUNK_SIZE = 2 MiB`、`MAX_CHUNK_SIZE = 4 MiB`）继续作为裸 chunk 直接存储在 `chunks/<hh>/<chunk_id_hex>`，无需二次打包拷贝。
- **目标 Pack 大小**：**8 MiB**（桌面端） / **4 MiB**（移动端友好上限，避免单包重试与内存峰值过高），单包大约可容纳 150–400 个小对象或缩略图。

### 3.2 热数据与冷数据严格分离（Hot vs Cold Packs）
为了避免破坏 `SyncMode::OnDemand` 的稀疏同步优势，**绝对不能把原图与缩略图混打在同一个 Pack 中**：
- **Hot Pack（`packs/hot/<hh>/<pack_id_hex>`）**：仅收录 `MediaMeta.thumbnail` 引用的 chunk。
  - 在 `OnDemand` 模式下，新设备执行首次同步时，只需整包顺序下载少数几个 Hot Pack（例如 10,000 张缩略图 ≈ 200 MiB → 仅 **25 次顺序 GET**），在本地解包写入 `ChunkStore` 即可瞬间渲染完整相册网格。
- **Warm/Cold Pack（`packs/cold/<hh>/<pack_id_hex>`）**：收录原图、预览图与普通文档的小 chunk。
  - 在 `OnDemand` 模式下按需 `hydrate_file` 时，通过 HTTP Range GET 精确拉取目标 chunk 所在的 `[offset, offset + len)` 字节区间，无需下载整个 8 MiB 包；而在 `SyncMode::Full` 模式下，若同一 Pack 命中率高（如命中字节 > 30%），可直接整包顺序下载后在内存中切分校验所有需要的 chunk，进一步把 N 次小 Range GET 合并为 1 次大 GET。

### 3.3 零知识密码学封装与目录格式
远端对象存储不可见每个 Pack 内部包含多少个文件、各文件的大小边界或类型。因此 Pack 的元数据必须加密认证：

1. **域分离密钥**：
   - 从 `VMK` 派生 `PackIndexKey = blake3::derive_key("limevault.v1.pack-index-key", VMK)`（与 `LocalDbKey` / `ChunkIdKey` / `MetaLogKey` 保持域分离）。
2. **不可变内容寻址包格式（`.lvpack`）**：
   ```text
   [ Chunk_0 Ciphertext ] [ Chunk_1 Ciphertext ] ... [ Chunk_{n-1} Ciphertext ]
   [ Encrypted Footer: XChaCha20-Poly1305(PackIndexKey, nonce_24, AAD="LVPK1"||vault_id||pack_kind, postcard(PackIndex)) ]
   [ Footer Length: u32 LE ] [ Magic: "LVPK\x01" (5B) ]
   ```
   - 其中 `PackIndex` 记录每个成员的 `(chunk_id: [u8; 32], offset: u64, len: u32)`。
   - 每个 `Chunk_i` 本身仍保留原有的 `XChaCha20-Poly1305` 密文与 `ChunkIdKey` 内容寻址 ID；下载/Range 读取后仍由本地执行 `v.keys().compute_chunk_id(&slice) == expected_cid` 校验，保持端到端完整性语义不变。
   - `pack_id` 由整包最终字节的 Keyed BLAKE3（或随机 256-bit ID + 内容校验）确定，全库不可变（Immutable）。
3. **尾部 Padding（可选防侧信道）**：
   - 如需隐藏最后一个对象的粗略大小，可按需对 Footer 前填充少量随机字节或依赖打包汇聚本身的模糊效果。

### 3.4 多端并发一致性（Loro CRDT + `PackManifest`）
多台设备可能离线导入不同照片后并发同步，不能互相覆盖同一个 Pack 文件：
- **每个设备只写入自己新生成的不可变 Pack 文件**：`packs/<kind>/<hh>/<pack_id_hex>`，天生无写写冲突。
- **索引收敛方式**：
  - 在 Loro CRDT 中新增轻量映射 `pack_chunks`：`chunk_id_hex -> PackLocation { pack_id, offset, len, kind }`（或者由上传设备在 `meta/packs/<pack_id>.idx.enc` 写入加密索引并在 CRDT 中仅登记活跃 `pack_ids` 集合，避免 CRDT 文档随每个小 chunk 膨胀）。
  - **推荐混合方案**：在 CRDT 中只记录 `(pack_id, kind, total_bytes, chunk_count)` 列表，各端拉取新日志时顺带一次性拉取对应的 `meta/packs/<pack_id>.idx.enc`（或读取 Pack 末尾 Footer）并缓存在本地加密 `redb` 的 `PACK_CHUNK_INDEX_TABLE` 中，从而兼顾 CRDT 日志轻量化与多端幂等收敛。
  - 若两台设备极小概率独立打包了同一个 `chunk_id`（仅在导出再重复导入极特殊场景才会出现，因为每次导入随机生成 `FileDek`），Loro LWW 收敛后任一指向均有效，旧 Pack 会在后续 Repack/GC 中被安全清理。

### 3.5 远端 GC 与 Repack（碎片整理）策略
Packfile 引入的核心新问题是**逻辑删除后的空间放大（内部碎片）**：当用户删除部分照片时，原 Pack 中只有部分 chunk 变成孤儿，不能直接删掉整个 Pack。

建议采用与现有 `gc_remote_orphan_chunks_impl` 兼容的**双阶段安全回收机制**：
1. **水位线触发 Repack**：
   - 计算每个远端 Pack 的存活率：`live_ratio = live_bytes_in_pack / pack_total_bytes`。
   - 对 `live_ratio == 0` 的 Pack：只要其创建时间超过 `DEFAULT_GC_MIN_AGE`（默认 24 小时），直接 `op.delete()` 删除整包及其索引，**零下行流量成本**。
   - 对 `0 < live_ratio < 0.60`（碎片率 > 40%）的 Pack：标记为 Repack 候选。
2. **带宽/出口流量感知（Egress-Aware）**：
   - **Cloudflare R2 / Backblaze B2 / 本地 NAS / WebDAV**（出口流量免费或极低）：自动执行 Repack（下载旧 Pack 中仍存活的 chunk 或直接复用本地 `ChunkStore` 已有块 → 写新 Pack → 更新 CRDT/索引 → 超过宽限期后删除旧 Pack）。
   - **AWS S3 / 阿里云 OSS**（公网出口流量约 \$0.09/GB）：默认优先使用本地 `ChunkStore` 中已有的存活 chunk 重新打包（**零 S3 下载流量**！），仅在本地已驱逐（`OnDemand` 模式）且空间浪费超过用户设定阈值时才从 S3 拉取重建，避免为了省 \$0.023/GB/月的存储费而花掉 \$0.09/GB 的出口流量费。

### 3.6 OpenDAL 后端 Range-Read 兼容性矩阵

| 后端类型 | HTTP Range GET (`op.read_with().range(..)`) | 建议策略 |
| :--- | :--- | :--- |
| **S3 / R2 / MinIO / OSS / B2** | 原生支持且按字节计费传输 | `Full` 同步优先整包下载解包；`OnDemand` 单文件 `hydrate_file` 使用精确 Range GET |
| **Fs（本地 / NAS SMB / NFS）** | 原生支持 `seek + read` | Range GET 直接零开销局部读取 |
| **WebDAV** | 多数服务端支持（Nextcloud/Alist/Caddy 支持，少数老旧服务端可能返回 `200 OK` 全量流） | 需检测返回值是否超出请求范围；对不支持 Range 的 WebDAV 自动限制 Pack 上限为 2–4 MiB |
| **Google Drive / OneDrive / Dropbox** | 受 API 速率限制与部分端点对 Range 行为差异影响 | 小对象本身也是这些网盘的限流重灾区，Pack 对其提速极大；建议此类后端使用较小 Pack（2–4 MiB）并在 `OnDemand` 下按整包缓存 |

---

## 4. 量化收益对比模型

假设典型家庭媒体库规模：**50,000 张照片**（平均原图 3.5 MiB + 预览 150 KiB + 缩略图 20 KiB ≈ 共 183 GiB）+ **500 段视频**（平均 80 MiB ≈ 40 GiB），总有效数据约 **223 GiB**。

| 指标 | 基线（256 KiB + 每次 HEAD） | 当前已实现（动态 1–4 MiB + `remote_known_chunks`） | 未来叠加 Packfile（方案 A：8 MiB Pack） |
| :--- | :--- | :--- | :--- |
| **远端对象总数** | ~917,000 个 | ~230,000 个（降低 **4.0×**） | ~83,000 个（相对基线降低 **11×**） |
| **首次全库上传 S3 PUT 次数** | ~917,000 次（\$4.59） | ~230,000 次（\$1.15） | ~83,000 次（\$0.42） |
| **增量新增 100 张照片的 S3 HEAD 次数** | 单远端 300 次；多远端全库扫描可达 **917,000+ 次** | **0 次**（由 `remote_known_chunks_v1:` 消除） | **0 次** |
| **新设备 `OnDemand` 拉取 5 万张缩略图** | 50,000 次 GET | 50,000 次 GET | **~130 次顺序 GET**（提速 10×～50×） |
| **100 GiB 纯视频库同步（S3 PUT + GC LIST）** | ~419,430 次 PUT（\$2.10），420 次 LIST | ~25,600 次 PUT（\$0.13），26 次 LIST（降低 **16×**） | ~25,600 次 PUT（大视频直存不打包，零额外拷贝） |
| **S3 Standard-IA 小文件容量虚高（缩略图+预览）** | 5 万×128K + 少数预览惩罚 | 5 万×128K（缩略图仍按 128K 计费，~6.4 GiB 计费换 1 GiB 实存） | **0 惩罚**（全部打包为 8 MiB 大对象，按实际容量计费） |

---

## 5. 分阶段实施路线图

1. **Phase 1（已完成）**：动态分块（256 KiB / 1 MiB / 2 MiB / 4 MiB）+ 字节预算缓存（`EncryptedChunkStream` / `EncryptedRangeServer`）+ 同步流控切片与内存信号量 + `remote_known_chunks_v1:` 消除 S3 冗余 `HEAD`。
2. **Phase 2（建议下一步，对应方案 C）**：**Hot Pack（缩略图专用 Pack）**
   - 仅将 `MediaMeta.thumbnail` 的 `< 256 KiB` 密文块在推送阶段打包成 4 MiB `packs/hot/` 包；
   - 无需复杂 Range 读取，`OnDemand` 设备整包下载并本地拆解存入 `ChunkStore`，可立刻解决新设备首次同步海量照片缩略图的延迟与一半以上小文件 S3 请求。
3. **Phase 3（完整方案 A）**：**全量小块 Cold Pack + Range 按需水合 + 本地零出口 Repack**
   - 扩展至所有 `<= 512 KiB` 的冷数据块，接入 OpenDAL `read_with().range()` 实现单文件精确 Range 水合，并在 `maintenance.rs` 中引入基于存活率水位线与本地优先重打包的远端 Pack GC。

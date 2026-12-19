# Private Vault — 架构与密码学协议规范 (v0.1)

本项目是一个桌面优先、密码学安全、面向照片与视频体验优化的私密文件保管库。
核心引擎（密码学、本地数据库、内容块存储、跨设备同步）采用 **100% 纯 Rust**，UI 层使用 **Slint**，多媒体解码在桌面端按 feature 支持 FFmpeg 硬件加速，整体以 **GPL-3.0-or-later** 开源。

## 1. Workspace 分层

- `crates/vault-crypto`：100% 纯 Rust，零磁盘/网络 I/O。负责密钥派生、主密钥封装、`vault.header` 编解码、支持随机 Seek 的分块 XChaCha20-Poly1305 加解密流与内存安全擦除。
- `crates/vault-store`：100% 纯 Rust。基于 `redb` 自定义 4 KiB 页级 AEAD `StorageBackend` 实现整库落盘加密，提供不可变内容寻址块存储（CAS）、媒体衍生资产引用计数 GC、EXIF 时间线索引、**虚拟相册 / 收藏夹 / 多标签交集索引**、同步状态加密存储与文件导入/导出/校验。
- `crates/vault-media`：纯安全 Rust 媒体管线——图片（EXIF 拍摄时间与方向矫正、`fast_image_resize` SIMD 缩略图/预览图生成、`ThumbHash` 编解码）+ 加密视频与伴音（导入时 `ffprobe` 自动提取时长/分辨率/音轨与关键帧加密封面；播放时通过 256-bit 随机令牌认证回环 `EncryptedRangeServer` 直连 `EncryptedChunkStream`，配合 `PcmAudioFeeder` (`ringbuf`) + `AudioMasterClock` 与 `audio-cpal` 原生伴音后端 / `ffplay` 零依赖回退，实现**零明文落盘**的精密音画同步流式播放）。
- `crates/vault-sync`：100% 纯 Rust 跨设备同步引擎（Apache OpenDAL 支持本地/NAS 目录、WebDAV、S3/R2/MinIO/OSS；Loro CRDT 细粒度可合并容器 `files` / `albums` / `album_members` / `file_annotations(tags, favorite, note)`，通过 Append-Only 加密增量日志 `meta/logs/<device_id>/<seq>.enc` 实现多端离线并发编辑无冲突收敛）。
- `crates/vault-desktop`：Slint 桌面端主程序（锁屏解锁/建库、左侧栏库视图/收藏夹/虚拟相册/多标签 AND 过滤、虚拟化相册网格与多选批量操作栏、视频时长角标与加密封面、LRU 纹理缓存、ThumbHash 秒出占位图、Lightbox 大图预览缩放与快捷标星/相册/标签编辑、内置零落盘加密视频与伴音播放器、跨设备同步配置与一键同步）。
- `crates/vault-cli`：命令行工具（`init` / `import` / `ls` / `export` / `delete` / `verify` / `passwd` / `sync` / `clone-remote` / `album` / `tag` / `fav`）。
- 质量保障：`warden.toml` + `.github/workflows/ci.yml` + Git `pre-commit`/`pre-push` 钩子接入 `cargo-warden`（分层 DAG 边界、复杂度、文件长度、代码卫生 `forbid_unsafe`、Manifest 一致性、CI Parity、Slint `theme.slint` 颜色规范及本地门禁 `cargo warden gate`）。

## 2. 密钥体系与域分离

1. **Vault Master Key (`VMK`, 32 字节随机)**：每个保管库唯一，永不以明文落盘。
2. **主密码槽位**：
   - `KEK = Argon2id(password, salt, m_cost, t_cost, p_cost)`
   - 用 `KEK` + 随机 24 字节 Nonce 以 `XChaCha20-Poly1305` 封装 `VMK`，AAD 绑定 `magic || version || vault_id || slot_type`。
3. **恢复密钥槽位**：
   - 初始化时生成 32 字节随机 Recovery Key（展示为 Base32 分段字符串）。
   - 用 `BLAKE3 derive_key("private-vault.v1.recovery-kek", recovery_key)` 派生 `RKEK` 并独立封装同一份 `VMK`。
   - 修改主密码或用恢复密钥重置密码时，仅重新封装槽位，无需重加密库内数据。
4. **子密钥域分离（BLAKE3 `derive_key`）**：
   - `LocalDbKey`：`derive_key("private-vault.v1.local-db-key", VMK)` —— 保护本地 `redb` 加密页后端；
   - `ChunkIdKey`：`derive_key("private-vault.v1.chunk-id-key", VMK)` —— Keyed BLAKE3 计算密文块内容寻址 ID，防止云端明文确认攻击；
   - `MetaLogKey`：`derive_key("private-vault.v1.meta-log-key", VMK)` —— 保护后续跨设备 CRDT 增量日志；
   - `DEK`（32 字节随机）：**每个文件独立随机生成**，存于加密元数据中，实现文件级密钥隔离。

## 3. 分块 AEAD 格式与随机 Seek

文件明文按固定 `chunk_size`（默认 256 KiB）切块，单块独立使用 `XChaCha20-Poly1305` 加密：

- **Nonce (24B)**：`nonce_prefix[0..16] || chunk_index_be_u64`
- **AAD (41B)**：`vault_id[0..16] || file_id[0..16] || chunk_index_be_u64 || is_final_u8`
- **密文块长度**：`plain_chunk_len + 16B (Poly1305 Tag)`

该构造满足：
- **O(1) 随机 Seek**：视频播放或大文件读取只需定位 `chunk_index = offset / chunk_size`，无需解密前缀或落盘明文；
- **强完整性**：严格防御块重排、跨文件替换、单块篡改与尾部截断攻击。

## 4. 全 Rust 整库加密：`EncryptedPageBackend` (`redb`)

`redb` 本地索引库通过自定义 `StorageBackend` 实现全盘页级认证加密：

- **文件头（64 字节）**：`magic("PVDB\x01\x00\x00\x00") || db_salt(32B) || logical_len(u64 LE) || reserved(16B)`。
- **物理页槽（4136 字节 / 页）**：每个 4096 字节逻辑页映射至 `64 + page_index * 4136`：
  - `nonce (24B, 每次写入随机刷新) || ciphertext (4096B) || tag (16B)`
  - `AAD = "PVDB1" || db_salt(32B) || page_index_be_u64`
- 所有表名、键、时间线、文件名、文件 DEK 在磁盘上均为认证密文；任意 1 bit 篡改均在读取页时立即触发认证失败。

## 5. 目录布局（单库根目录）

```text
<vault-root>/
├── vault.header              # 序列化后的头信息与主密码/恢复密钥封装槽位
├── index.redb.enc            # 经 EncryptedPageBackend 加密的本地 redb 索引库
└── chunks/
    └── <hh>/<chunk_id_hex>   # 不可变密文块（原子写入：先写 .tmp 再 rename）
```

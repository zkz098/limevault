# Private Vault — 架构与密码学协议规范 (v0.1)

本项目是一个桌面优先、密码学安全、面向照片与视频体验优化的私密文件保管库。
核心引擎（密码学、本地数据库、内容块存储、跨设备同步）采用 **100% 纯 Rust**，UI 层使用 **Slint**，多媒体解码在桌面端按 feature 支持 FFmpeg 硬件加速，整体以 **GPL-3.0-or-later** 开源。

## 1. Workspace 分层

- `crates/vault-crypto`：100% 纯 Rust，零磁盘/网络 I/O。负责密钥派生、主密钥封装、`vault.header`（支持 v1 向下兼容读取与 v2 动态多 `KeySlot`：密钥文件 / 额外密码槽位 / 恢复密钥轮换）编解码、支持随机 Seek 的分块 XChaCha20-Poly1305 加解密流与内存安全擦除。
- `crates/vault-store`：100% 纯 Rust。基于 `redb` 自定义 4 KiB 页级 AEAD `StorageBackend` 实现整库落盘加密，提供不可变内容寻址块存储（CAS）、媒体衍生资产引用计数 GC、EXIF 时间线索引、**虚拟相册（自定义封面与简介） / 收藏夹 / 多标签交集 / 加密备注 / 回收站软删除与恢复 / 文件重命名**、同步状态加密存储与文件导入/导出/校验。
- `crates/vault-media`：纯安全 Rust 媒体管线——现代图片与动图（JPEG/PNG/WebP/GIF/BMP/TIFF 纯 Rust 解码，HEIC/HEIF/AVIF/JXL/RAW 零落盘内存管道与内嵌预览提取、完整 EXIF 元数据提取、动态 GIF/WebP 帧解码、无损旋转/镜像、`fast_image_resize` SIMD 缩略图/预览图生成、`ThumbHash` 编解码）、独立加密音频（MP3/FLAC/OGG/WAV/M4A 封面/时长提取与流式播放）、零落盘 PDF 检视与 `pdftoppm` 内存分页渲染、多线程批量导入（BLAKE3 去重、子目录自动映射相册、入库校验后可选删除或全零覆写清理源文件）+ 加密视频与伴音（导入时 `ffprobe` 自动提取时长/分辨率/音轨与关键帧加密封面；播放时支持 0.5x–2.0x 倍速、逐帧步进、截帧加密入库、内嵌文本字幕轨内存提取，通过 256-bit 随机令牌认证回环 `EncryptedRangeServer` 直连 `EncryptedChunkStream`，配合 `PcmAudioFeeder` (`ringbuf`) + `AudioMasterClock` 与 `audio-cpal` 原生伴音后端 / `ffplay` 零依赖回退，实现**零明文落盘**的精密音画同步流式播放）。
- `crates/vault-sync`：100% 纯 Rust 跨设备同步引擎（Apache OpenDAL 支持本地/NAS 目录、WebDAV、S3/R2/MinIO/OSS；Loro CRDT 细粒度可合并容器 `files` / `albums` / `album_members` / `file_annotations(tags, favorite, note)` / `trashed_files`，通过 Append-Only 加密增量日志 `meta/logs/<device_id>/<seq>.enc` 实现多端离线并发编辑、软删除与恢复无冲突收敛）。
- `crates/vault-desktop`：Slint 桌面端主程序（锁屏密码/恢复密钥/Windows Hello/Keyfile 解锁与从远端克隆保管库向导、空闲自动锁定与 `Ctrl+L` 紧急锁屏、隐私遮罩 `Ctrl+Shift+H`、恢复密钥轮换与剪贴板定时自动清空、左侧栏库视图/音频/收藏夹/回收站/虚拟相册封面与简介编辑/多标签 AND 过滤、虚拟化相册网格与多选批量导出/移入回收站/恢复/彻底删除、Lightbox 滚轮缩放平移/旋转镜像/GIF 与 WebP 动图播放/幻灯片放映/EXIF 详情与 GPS 脱敏面板/加密备注与全库检索/内联重命名/设为相册封面、内置零落盘加密视频（倍速/逐帧/截帧入库/字幕/全屏/自动连播）+ 独立音频播放器 + 加密文本/Markdown 查看与内联编辑 + 新建加密笔记 + PDF 零落盘查看器、跨设备同步配置与一键同步）。
- `crates/vault-cli`：命令行工具（`init` / `import` / `ls` / `export` / `delete` / `verify` / `passwd` / `rotate-recovery` / `keyfile` / `trash` / `rename` / `note` / `sync` / `clone-remote` / `album` / `tag` / `fav`）。
- 质量保障：`warden.toml` + `.github/workflows/ci.yml` + Git `pre-commit`/`pre-push` 钩子接入 `cargo-warden`（分层 DAG 边界、复杂度、文件长度、代码卫生 `forbid_unsafe`、Manifest 一致性、CI Parity、Slint `theme.slint` 颜色规范及本地门禁 `cargo warden gate`）。

## 2. 密钥体系与域分离

1. **Vault Master Key (`VMK`, 32 字节随机)**：每个保管库唯一，永不以明文落盘。
2. **主密码槽位**：
   - `KEK = Argon2id(password, salt, m_cost, t_cost, p_cost)`
   - 用 `KEK` + 随机 24 字节 Nonce 以 `XChaCha20-Poly1305` 封装 `VMK`，AAD 绑定 `magic || version || vault_id || slot_type`。
3. **恢复密钥槽位与轮换**：
   - 初始化时生成 32 字节随机 Recovery Key（展示为 Base32 分段字符串）。
   - 用 `BLAKE3 derive_key("private-vault.v1.recovery-kek", recovery_key)` 派生 `RKEK` 并独立封装同一份 `VMK`。
   - 修改主密码、轮换恢复密钥或用恢复密钥重置密码时，仅重新封装对应槽位，无需重加密库内数据。
4. **v2 动态多密钥槽位（向下兼容读取 v1）**：
   - `vault.header` v2（Magic `PVLT\x00\x02`）在保留 v1 主密码/恢复密钥槽位 AAD 兼容性的基础上，支持最多 32 个动态 `ExtraKeySlot`（`Keyfile { salt }` 与额外 `Password { salt, argon2 }`）；
   - `Keyfile` 槽位以 `BLAKE3 derive_key("private-vault.v2.keyfile-kek", salt || BLAKE3(keyfile_bytes))` 派生 KEK 并以 `PVLT\x00\x02 || v2 || vault_id || slot_type || slot_id` 作为 AAD 独立封装 `VMK`；v1 保管库绑定首个 Keyfile 时可无缝升级为 v2。
5. **子密钥域分离（BLAKE3 `derive_key`）**：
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

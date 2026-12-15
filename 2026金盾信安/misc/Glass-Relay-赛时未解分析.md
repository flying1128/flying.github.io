# Glass-Relay（task_id=34, Misc, 500PT）· 未解记录 / 交接笔记

> **归档说明**：本文来自战队本地解题记录（比赛期间完成），已去除学校/队伍/姓名/手机号等个人信息；文中相对路径指原解题工作目录，附件与利用脚本未随本文归档。

状态：**未拿到 flag**（截至 2026-12-13 12:55）。本文件记录已完成的取证、已排除的思路、以及最有希望的后续方向，供接手者直接续做。

## 1. 附件与产物

| 路径 | 说明 |
|---|---|
| `misc/Glass-Relay/Glass-Relay/incident.pcapng` | 1,261,052 B，7656 包，305.25 s |
| `misc/Glass-Relay/Glass-Relay/flag.vault` | 443 B JSON，`schema = glass-relay-threshold-vault-v6` |
| `misc/Glass-Relay/work/cap_spin_server.jpg` / `cap2.jpg` | 从网盘滑块验证页里抠出的原始验证图（取图手法见 §5） |
| `misc/Glass-Relay/Glass-Relay/*.py` | 本次写的分析脚本（见 §4） |

vault 全文：

```json
{"case_id":"gr-fe261adef296b5536779",
 "ciphertext_b64":"ojWcPv7A7wfEU8M98jCzS+t4ZvALfDHKT+r3taTNGESepENmhQxigUpYOy2+x+eTJVQVDrZV",
 "hpke":{"ciphertext_b64":"9TtQDJ/bUJsRQbti5/7VebqtSsD5RoeBsb0NPBsRSFQl8uYw56cZjs1kpgQGhAW2",
         "enc_b64":"HdGfzmW6VCzQ3N8XxxhB47tmhbBUPM2QqvdgXvcsGVk="},
 "nonce_b64":"d5woeLhUuaRGvDcB",
 "policy_digest_sha256":"e1e75d82d66d2dfebe99ac44333c80dfee7c5cd7493eb3eb88b59d91ff00a12b",
 "schema":"glass-relay-threshold-vault-v6"}
```

结构读数：外层 `ct` 54 B = **38 B 明文 + 16 B AEAD tag**（flag 长度量级）；`nonce` 12 B（GCM/ChaCha 通用）；`hpke.ct` 48 B = 32 B + 16 B tag（像是被信封加密的 32 B 会话密钥）；`hpke.enc` 32 B（X25519 公钥形态，hex 头 `1dd19fce65ba542c`）。

## 2. pcapng 结构事实（可复用）

```
capinfos -M: 7656 packets / 305.25 s / time base 1970-01-01 08:00:14（合成抓包）
接口：ble(bluetooth-le-ll, 1025 包) + wifi(radiotap/802.11, 6631 包)
协议分层：radiotap→wlan→llc→ip→tcp 3502；→udp:data 2241；→udp:quic 821；→tcp:tls 50；bluetooth:btle 1025
无 DNS / ARP / DHCP / 802.11 管理帧（17 个 malformed）
最大 TCP 会话：198.51.100.22:443 ↔ 10.159.175.24:27793（tcp.stream==3，1945 帧 / 314 KB）
QUIC：10.159.175.{22:4433,23:4434,25:4435,26:4436} ↔ 198.51.100.22:443，共 821 帧
另有一批 10.159.175.40~63 ↔ 198.51.100.40~63 的 TLS 流（每条 60~95 帧）
```

- 应用层负载以 `17 03 03 00 4f`（TLS Application Data）开头，**没有握手包**，`quic.*` 字段全空 → 不可解密、也无 QUIC 头可解；`strings -n 6` 909 条全是随机串。
- BLE 侧 1025 帧同一连接（Access Address `0x7fe8b2db`），LLID=0x02、length 32、`btle.control_opcode` 全空，L2CAP 未解析、CRC unchecked → 负载为随机字节，无明文 ATT。
- **自定义协议 GRML（重点）**：`frame contains 47:52:4d:4c` 命中 **帧 16–32**，全部是 `_ws.malformed` 的 wlan 帧，去掉 radiotap(24 B)+802.11(24 B) 后 magic = `GRML`（Glass Relay）。17 帧体见 `grml_hex.txt`，字段解读：

  `ver=01 | seq=00..0f | plen∈{0e,0d,0b,07}(循环 14/13/11/7) | 00 | offset(BE16)=0,0x0a,0x14,…,0x96（每帧 +10） | 0x09+10*seq | 随机负载`

  异常帧 **32**：`GRML 01 03 08 00001e00 27 21a91eec408ff293` —— seq 重复 03、plen=08≠07、内容与帧 19 不同（注入/重放嫌疑）。

## 3. 已排除（含证据）

1. **直接按 policy_digest 派生密钥**：`bytes.fromhex(digest)`、`sha256(digest_hex/upper)`、`sha256(case_id)`、`sha256(schema)`、`sha256(policy+case)`、`sha256(case+policy)` → AES-GCM tag 全错（ValueError）。
2. **248 个静态候选密钥**（raw/sha256/HKDF/PBKDF2-SHA256×4 轮数、GAME/game/glass-relay/Glass-Relay/jdxab/34 等口令，AAD 6 种）→ 无命中（`vault_probe.py`）。
3. **小整数 X25519 私钥爆破** 1..30000（secret→raw/sha256/HKDF(info∈{空,glass-relay,schema,case})）→ 无命中（`vault_probe.py` 第二段）。`vault_x25519.py` 支持扩到任意区间，直接 `python vault_x25519.py 1 1000000`。
4. **policy 明文猎取**：对 pcapng 全部 7656 帧、每帧所有后缀（约 1M 次）计算 sha256 比对 `policy_digest_sha256` → 无命中（`digest_hunt.py`）。说明 policy blobs **不在抓包里**（极可能是纯装饰字段）。
5. **材料派生密钥**：GRML 拼接/排序、BLE 负载、TLS 负载、`enc`、vault 原文 → raw/sha256/md5x2/HKDF 派生，AES-GCM 与 **ChaCha20-Poly1305** 双算法 × 6 种 AAD × 内外两层 ct → 1776 次尝试全灭。
6. **网盘路线（已作废，勿重复）**：`/share/verify` 恒 `errno=-62`（人机验证门禁）、`/share/tplconfig` `errno=2`、`/api/sharedownload` 无 sign→`errno=2`、sign 空→`errno=113`「验证码签名错误」、`/share/download`→`errno=112`、`/share/transfer`→`errno=200025`「获取分享信息失败」。i.e. 纯 Python 拿 dlink 已彻底走不通；滑块是 passport 旋转验证码（`.passMod_spin-*`），拖动行程 241 px，松手即提交，失败换图。
7. 平台附件接口：`Client().download_attachment(34, ...)` → `{"code":0,"msg":"该项目不存在附件!"}`（题目附件只走网盘）。

## 4. 本次写的脚本

- `pcapng_raw.py` —— 30 行纯 Python pcapng(EPB type=6) 解析器，`struct.unpack_from("<IIIII", ...)` 取 iface/ts/cap/orig，`off+28` 起为包体。任何 CTF 流量题没有 tshark 时的兜底。
- `parse_grml.py` / `grml_hex.txt` —— 从 `tshark -x` 文本抽 magic=GRML 的 17 帧。
- `vault_x25519.py` —— 小标量 X25519 爆破 + 多 KDF 派生 + 双层 AEAD 校验。
- `vault_probe.py` / `vault_probe2.py` —— 静态/材料派生密钥矩阵（含 ChaCha20）。
- `digest_hunt.py` —— sha256 摘要反查（帧后缀暴力）。

## 5. 滑块验证图「零上下文」取图手法（值得记住）

页面里 `img.passMod_spin-background.src` 指向 `https://passport.baidu.com/cap/img?ak=..&id=..&tk=..`；直接 requests 抓是 0 字节（缺 passport 会话）。正确姿势：**在页面同源上下文 fetch 成 blob**（CORS 允许），再 `URL.createObjectURL(blob)` + 动态 `<a download>` 点击，用 `ego_download(triggerScript=...)` 落地 —— 图片不进模型上下文、只落到磁盘，之后用 PIL 拼候选图再目视。

## 6. 建议的下一步（按性价比）

1. **GRML 帧 32 的注入帧**：把 17 帧当"透明中继"日志，`seq 03` 的双版本可做 XOR 差分（`0c9e07273338c52f` vs `21a91eec408ff293` → 8 B 里 4 B 不同）；若协议里 plen/offset 隐含分片顺序，可能拼出 policy 或 key。
2. **threshold vault 语义**：`glass-relay-threshold-vault-v6` + `policy_digest` + `hpke.enc` 三件套像是某个真实实现（阈值解密/策略校验）。若能定位实现（搜 `threshold-vault-v6`、`policy_digest_sha256` 字段名），密钥派生方式即可知，题目即可解。
3. **蓝牙 LL 加密**：若 1025 个 LL 数据 PDU 是同一条加密连接，考虑 `btle` 的 SK 派生或已知明文攻击；先 `tshark -r -Y btle -T fields -e btle.length -e btle.llid` 看长度分布是否有规律（如全部 32 B 说明是固定块）。
4. **时序/长度隐写**：17 帧 GRML 的 plen 序列 `14,13,11,7` 循环 = 45 一组，四帧一循环，可能编码 base-N；另 `tshark -T fields -e frame.time_delta` 看是否有 0/1 调制。

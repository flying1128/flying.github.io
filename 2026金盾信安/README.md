# 2026 金盾信安（第八届“金盾信安杯”网络与数据安全大赛）

> 2026 年“金盾信安杯” WriteUp 归档：线上公开合集（19 题）＋ 战队本地解题记录（含 Pwn 赛道 Android 题、未解分析），按 Web / Pwn / Reverse / Misc / Crypto 分类整理。

## 赛事概览

- **名称**：2026 年第八届“金盾信安杯”网络与数据安全大赛
- **时间**：2026-12-12 09:00–17:00（线上 Jeopardy 解题赛）
- **题量**：30 题 / 9500 分 —— Web 6 题 2000 分、Pwn 5 题 1900 分、Reverse 6 题 1950 分、Misc 7 题 2100 分、Crypto 6 题 1550 分
- **本地战队记录**：共解出 13 题，累计 3350 分（本文档已去除学校、队伍、姓名、手机号等身份信息）
- **题目风格**：多阶段校验、错误线索/诱饵识别、跨步骤数据恢复；二进制方向大量出现自定义 VM、自研分配器、截断 nonce、格基约化、音视频/流量隐写等复合考点

## 来源与检索说明

1. **线上公开 WriteUp（19 题）**
   - 原文：微信公众号《2026第八届“金盾信安杯”网络与数据安全大赛题目WriteUp》，作者 @Shen
   - 链接：<https://mp.weixin.qq.com/s/KQtdEbSYcKICrlyq_ak9ew>
   - 抓取时间：2026-12-15
   - 覆盖：Web 2、Pwn 3、Reverse 5、Misc 4、Crypto 5，共 19 题；原文 flag 全部为 `flag{已脱敏}`
   - 本目录按题目拆分为独立文件，仅调整标题层级并移除外链图片，文字内容保持原意

2. **战队本地解题记录**
   - 来源为比赛期间本地保存的 WriteUp / 工作笔记（`solves/` 与官方模板成稿）
   - 提供：Pwn 赛道 Android 题 `android-svc-attach` 完整 WP、EREBOS / JINDUN / 汇流 / 锈蚀的守门人 / 出口管制 / 第一个公钥 的战队精解、错位第一层进展、Glass-Relay 赛时未解分析
   - 已清洗所有个人信息；本地记录中的已提交 flag 保留原样（比赛已结束）；文中相对路径指原解题工作目录，附件与利用脚本未随本归档上传

3. **Pwn 赛道 Android 题（`android-svc-attach`）的检索结果**
   - 线上公开合集未收录该题（合集只覆盖 Pwn 的 DEAD LETTER、JINDUN、PAC 三题）
   - 截至 2026-12-15，通过通用搜索引擎及 cn-sec、wx.secv.cc、ctfiot、ctfplus 等镜像/社区站内检索，**未发现该题的其他公开 WriteUp**
   - 本归档收录本地战队的完整解法：[pwn/android-svc-attach/README.md](pwn/android-svc-attach/README.md)（含 7 张实跑截图与 `svc_daemon` 协议逆向笔记）

4. **其他说明**
   - Glass-Relay 未出现在线上合集中，也未检索到公开 WP；本归档保留赛时取证与未解分析，状态标注为“未解”
   - 所有内容仅供安全学习与赛后复盘使用

## 目录

### Web

| 题目 | 归档文档 | 来源 |
|---|---|---|
| 同名不同人 | [同名不同人.md](web/同名不同人.md) | 线上 WP |
| 页影（PageShadow） | [页影-PageShadow.md](web/页影-PageShadow.md) | 线上 WP |

### Pwn

| 题目 | 归档文档 | 来源 / 状态 |
|---|---|---|
| DEAD LETTER | [DEAD-LETTER.md](pwn/DEAD-LETTER.md) | 线上 WP |
| JINDUN | [JINDUN.md](pwn/JINDUN.md) ｜ [战队精解](pwn/JINDUN-战队精解.md) | 线上 + 本地 |
| PAC | [PAC.md](pwn/PAC.md) | 线上 WP |
| **android（android-svc-attach）** | [README.md](pwn/android-svc-attach/README.md) ｜ [svc_daemon 协议](pwn/android-svc-attach/01-daemon-protocol.md) | **本地完整解题**（task_id=21，500PT；含 `evidence/` 截图） |

### Reverse

| 题目 | 归档文档 | 来源 |
|---|---|---|
| EREBOS | [EREBOS.md](reverse/EREBOS.md) ｜ [战队精解](reverse/EREBOS-战队精解.md) | 线上 + 本地 |
| 绡锁（SILK-LOCK） | [绡锁-SILK-LOCK.md](reverse/绡锁-SILK-LOCK.md) | 线上 WP |
| 锈蚀的守门人 | [锈蚀的守门人.md](reverse/锈蚀的守门人.md) ｜ [战队逆向解法](reverse/锈蚀的守门人-战队逆向解法.md) | 线上 + 本地 |
| 八号机器 | [八号机器.md](reverse/八号机器.md) | 线上 WP |
| 安全评测基准 | [安全评测基准.md](reverse/安全评测基准.md) | 线上 WP |

### Misc

| 题目 | 归档文档 | 来源 / 状态 |
|---|---|---|
| 众口铄金 | [众口铄金.md](misc/众口铄金.md) | 线上 WP |
| 暮钟十二响 | [暮钟十二响.md](misc/暮钟十二响.md) | 线上 WP |
| 信任链崩塌 | [信任链崩塌.md](misc/信任链崩塌.md) | 线上 WP |
| 盲区回执 | [盲区回执.md](misc/盲区回执.md) | 线上 WP |
| Glass-Relay | [Glass-Relay-赛时未解分析.md](misc/Glass-Relay-赛时未解分析.md) | 本地；**未解**（task_id=34，500PT，取证/排除/后续方向） |

### Crypto

| 题目 | 归档文档 | 来源 |
|---|---|---|
| 出口管制 | [出口管制.md](crypto/出口管制.md) ｜ [战队精解](crypto/出口管制-战队精解.md) | 线上 + 本地 |
| 第一个公钥 | [第一个公钥.md](crypto/第一个公钥.md) ｜ [战队精解](crypto/第一个公钥-战队精解.md) | 线上 + 本地 |
| 无名王的遗嘱 | [无名王的遗嘱.md](crypto/无名王的遗嘱.md) | 线上 WP |
| 错位（YZ5） | [错位-YZ5.md](crypto/错位-YZ5.md) ｜ [第一层进展](crypto/错位-第一层进展.md) | 线上完整解法 + 本地部分进展 |
| 汇流 | [汇流.md](crypto/汇流.md) ｜ [战队精解](crypto/汇流-战队精解.md) | 线上完整解法 + 本地多项式精解 |

## 各题一句话考点

| 方向 | 题目 | 核心技巧 / 工具 |
|---|---|---|
| Web | 同名不同人 | OIDC `canonical_subject` 规范化碰撞；历史授权码 subject 快照混用当前 AAL2；同 canonical 多 principal 绕职责分离；PBKDF2 8000 轮 + AES-256-GCM 六位十六进制口令爆破 |
| Web | 页影 | PHP 8.2 反序列化 POP 链（`\0Class\0prop` 私有属性）、`.htaccess` 重开 uploads 目录 PHP 解析、SUID 程序 `execlp("gzip")` 的 PATH 劫持 |
| Pwn | DEAD LETTER | glibc 2.35 堆 UAF + 改 chunk size、格式化字符串泄漏、tcache safe-linking 投毒、栈上伪造 note 改写返回地址、ORW ROP |
| Pwn | JINDUN | 自研 Wasm 子集解释器 + 能力表；手写 Wasm 模块、grow/save/restore UAF、arena 复用、伪造 `export_record` 能力记录 |
| Pwn | PAC | ARM64 裸机 + PAC；负索引越界 PEEK/POKE、复制已签名 trampoline 到普通 slot 的域混淆 |
| Pwn | android-svc-attach | arm64 Android 内核 misc 驱动 `(int32_t)off` 未校验 → 改写 `vault->data_ptr` 获得任意读写 → 遍历 `init_task.tasks` 把自己 fork 的 `SHX` 进程 cred 换成 init_cred；`vm_cli`/`svc.sock` 协议、串口交互 |
| Reverse | EREBOS | 表驱动 32-lane SPN 自定义 VM；动态 dump 表、正向复刻求逆、GF(256) 高斯消元、ChaCha20 解密 |
| Reverse | 绡锁（SILK-LOCK） | APK 加载 native `.so`；迷宫 BFS、自修改字节码 VM、z3 约束求解、Unicorn 仿真做 oracle |
| Reverse | 锈蚀的守门人 | 24 轮可逆状态机 + 4096 项查表；逆向回推 13 位输入，或 GPU 爆破 10¹³ 种子空间 |
| Reverse | 八号机器 | 无头 ELF（RWE 单段）自定义 VM；哈希链 + OpenMP 10⁸ 种子爆破 |
| Reverse | 安全评测基准 | 综合题：字节码 VM + ARX 逐字节爆破、ECDSA HNP LLL、WAV 频移隐写、PNG LSB + RC4 |
| Misc | 众口铄金 | PNG RGB LSB → SHA256-CTR；二阶字符打分表排名 + 已知明文过滤 + 前缀代价 DP / GPU PBKDF2 爆破 |
| Misc | 暮钟十二响 | WAV 频谱文字、摩斯、DTMF、回声隐藏；哈希栅栏、SHA-256 长度扩展、LCG 低位枚举、GF(2¹²⁷−1) Shamir 插值 |
| Misc | 信任链崩塌 | ECDSA 截断 nonce HNP + 格基约化；GCM 16-bit strap 爆破；RSA-CRT 故障注入分解 + Coppersmith |
| Misc | 盲区回执 | pcap 多 lane 纠删（lane 异或恢复）+ 截图 LSB → xorshift → 45 条 16 字节自定义 VM 逆向 |
| Misc | Glass-Relay | pcapng + 阈值 vault JSON + 网盘滑块图；GRML 帧结构、蓝牙/隐写候选方向（未解） |
| Crypto | 出口管制 | 截断 nonce 的 ECDSA → HNP → Kannan 嵌入 LLL；64-bit DLP 用 Pollard kangaroo |
| Crypto | 第一个公钥 | Merkle–Hellman 子集和背包格攻击（密度 0.399，python-flint LLL） |
| Crypto | 无名王的遗嘱 | GF(256) 矩阵相似、1D 距离几何、CRT/牛顿恒等式、ECC BSGS、Reed–Solomon、RSA Coppersmith 七阶段 |
| Crypto | 错位（YZ5） | GF(2)[θ] 线性化多项式/Ore 除法、Hensel 提升、超椭圆曲线 Jacobian DLP、二变量 Coppersmith |
| Crypto | 汇流 | 复合 ZIP 拆分 + SHAKE256/zlib FLW 磁带、GF(257) 19 元三次型 Hessian 同时对角化、自密钥维吉尼亚 |

## 能力沉淀

本归档对应的工具、环境与技巧已提炼为技能 `金盾信安`：`~/.dsh/skills/金盾信安/SKILL.md`（含当前环境可直接利用的能力矩阵，以及需额外下载的工具/虚拟机清单 `requirements-extra.md`）。

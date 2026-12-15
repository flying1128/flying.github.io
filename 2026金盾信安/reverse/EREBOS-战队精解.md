# EREBOS — Reverse 400PT

> **归档说明**：本文来自战队本地解题记录（比赛期间完成），已去除学校/队伍/姓名/手机号等个人信息；文中相对路径指原解题工作目录，附件与利用脚本未随本文归档。

> **flag**：`flag{erebos_9c8d2437077c0b8cdf6f3d6400218c793e49e3db5461ea79}`
> **一句话解法**：`loom` 是台 32 lane、18 轮 SPN 的字节码 VM；把它的表从内存里 dump 出来、用 Python 复刻正向并逐层求逆，就把 `target.bin` 反推回唯一 ticket，再把 ticket 喂回原程序即得 flag。
> 关键中间量（ticket）：`c6e85f62913915f04f53b7d1a76d5591e0149167f60d431d9f18bfff6ff08cd9`

| 项 | 值 |
|---|---|
| 分类 | reverse（虚拟机保护 / 表驱动对称密码） |
| 平台 | 金盾信安杯，task_id=2，400PT |
| 完成时间 | 2026-12-13 12:38 |
| 提交返回 | `{'code': 1, 'msg': '恭喜，提交的Flag正确!'}` |
| 附件 | `artifacts/src.zip` → `loom`(1,200,039B) / `target.bin`(32B) / `vault.bin`(117B) / `README.txt` / `SHA256SUMS` |
| 指纹 | loom `sha256 8c1e1334…fb6a14`，target `a4640055…275c5`，vault `9479e87e…683bb` |
| 脚本 | `scripts/emu.py`（Unicorn 模拟器）、`extract.py`（dump 表）、`loom_model.py`（正向）、`invert.py`（求逆）、`probe_*.py`（打点探针） |

---

## 1. 题目情报与初始判断

`README.txt` 原文（关键三句）：

```
The loom takes exactly 64 hex characters — a 32-byte ticket.
Thirty-two threads. The loom changes with the hands that touch it.
Find the one ticket that opens the sealed record.
```

- 输入恰好 64 hex → 32 字节 ticket，**flag 由程序自己打印**（ticket ≠ flag）。
- 「thirty-two threads」= 32 条 lane；「the loom changes with the hands」= 表/程序随输入变化。
- 无网络、无时钟操纵、无反调试 → 是一道纯算法题，不需要对抗环境。

`main`（`0x4010e0`，非 PIE、未 strip）的五段式校验链：

```
setup(0x4080c0, ticket)                       # 造表 + 造字节码程序
loom(0x4080c0, ticket, buf_a, spool)          # 跑 20131 步 VM，产出 32B buf_a + 0x440 spool
digest  = H_404360(spool, 0x440)
key_enc = H_404360("LOOM/enc/v1" ‖ ticket ‖ digest ‖ target)
key_mac = H_404360("LOOM/mac/v1" ‖ ticket ‖ digest ‖ target)
tag     = AEAD_4043c0(key_mac, vault, len)
if memcmp(buf_a, target, 32):  "The loom remains silent."
if memcmp(tag, vault+0x18, 32):"The loom remains silent."
puts(decrypt_404590(key_enc, vault+8, 1, vault+0x18, len))
```

**为什么不能 patch 掉 `memcmp`**：解密密钥 `key_enc` 的输入里含 `ticket`，patch 之后打印的是垃圾明文。校验和加密共用同一个秘密，这类设计只能真求 ticket。

---

## 2. 判型：`loom` 是一台字节码 VM

`0x403d14` 是 VM 主循环，每轮做四件事：

```asm
403d14  imul esi, ebx, 0x9e3779b9      ; 混淆用 PRNG
403d1e  mov  r14d, [rbp+0x108084]      ; ctrl1
403d25  shl  rax, 4 / add rax, rbp     ; rax = 记录基址 + ebx*16
403d31  mov  r9d, [rax+0xb9554]        ; rec[4:8]  ← 混淆后的立即数
403d38  xor  r9d, [rbp+0x108080]       ; ^ ctrl0
403d45  xor  r9d, esi                  ; ^ rol(ebx*黄金比例)
403d48  mov  r13d, [rax+0xb9550]       ; rec[0:4]  ← 下一跳 ebx 的 xor 项
403d4f  movzx eax, byte [rax+0xb9558]  ; rec[8]    ← opcode 表索引
403d56  xor  r9d, ecx                  ; ^ (ebx+1)*0x85ebca6b
403d6b  cmp  byte [rbp+rax+0x107f80], 6
403d81  jmp  qword ptr [rax*8+0x405020]  ; 7 个 handler
```

- 记录表：`0x4C1610` 起 **20131 条 × 16B**；opcode 表在 `0x510040`（256B）；控制块 `0x510140/44/48`。
- 下一跳：`ebx = ebx*0x7f4a7c15 + ctrl1; ebx ^= rec[0:4]`，`ebx <= 0x4ea2` 继续，实测**恰好跑满 20131 步**。
- **每个算子的「立即数」不写在记录里**，而是记录里存一个值、再 xor 三个 PRNG 项得到（`rec[4:8]` 是反解出来的）——这让静态看表毫无意义，必须动态观察。

> 知识点｜为什么 VM 要混淆立即数：如果记录里直接写 `op=2, j=3, i=7`，静态 dump 一张表就能还原算法。把立即数换成「与运行期 PRNG 异或」后，表和程序都不再自解释。

打点脚本 `scripts/probe_ops.py`（hook `0x403d81`）统计出算子分布：

```
opcode counts: {1: 576, 2: 18432, 3: 576, 5: 34, 4: 512, 6: 1}  total 20131
```

`18432 = 18×1024`、`576 = 18×32`、`512 = 16×32`、`34 = 18+16` —— 一眼就是「18 轮 × 32 lane + 16 个附加轮」的 SPN 结构。

> 知识点｜用调用次数反推算法骨架：VM 的调度顺序被打乱时，**执行次数**仍然精确等于算法参数。看到 1024 就想 32×32 矩阵，看到 32 就想按 lane 处理。

---

## 3. 算子语义（`r9 = round | j<<5 | i<<10`）

7 个 handler（跳转表 `0x405020`）：

| opcode | 地址 | 语义 |
|---|---|---|
| 0 | `0x403e42` | halt（未使用） |
| 1 | `0x403f79` | `r15 = T2[r*32 + T1[r*32+j]]` — 取轮密钥字节 |
| 2 | `0x403f09` | `r15 ^= gmul(M[r*1024 + T1[r][j]*32 + E[r][i]], state[i])` — 矩阵一行的乘累加 |
| 3 | `0x403ed8` | `tmp[j] = S[(r*32+j)*256 + r15]` — 过 S 盒 |
| 4 | `0x403db2` | `tmp[j] = P[(W[r]+4r)*32+j][ (state[X1[r][j]]*X3[r][j] + X2[r][j]) & 0xff ]` — 置换 + 仿射代换 |
| 5 | `0x403e9f` | `state = tmp`，并把 `tmp` 追加进 spool（共 34 条 32B 快照 = 0x440） |
| 6 | `0x403d88` | `buf_a = state`，返回 |

执行流（`scripts/probe_flow.py` 实测）：

```
round 0..17: 32 × ( op1 → op2×32 → op3 ) → op5(提交)
             若 round ∈ [1,16]: 32 × op4 → op5(提交)
最后 op6 → buf_a
```

写成公式（`st` = 32 字节状态，`K` 轮密钥、`C` 系数、`S` 盒）：

```
for r in 0..17:
    tmp[j] = S[r][j]( K[r][j] ^ XOR_i gmul(C[r][j][i], st[i]) )     # MixColumns + AddRoundKey + SubBytes
    st = tmp
    if r in 1..16:
        st[j] = P[r-1][j]( (st[X1[j]] * X3[j] + X2[j]) & 0xff )     # ShiftRows + 仿射
```

> 知识点｜SPN 在字节码里的伪装：`MixColumns` 被拆成 1024 条「单点乘 + 异或」，每条只动 1 个字节；人眼看汇编只会看到 32 次查表和异或，看不到矩阵。**矩阵是靠 `1024` 这个次数认出来的。**

---

## 4. 关键实验：表到底依不依赖 ticket？

`setup` 用 ticket 派生的 MurmurHash64A 种子生成全部表，差分测试确认**两份 ticket 的表逐字节不同**（S 盒 147456B、系数表 18432B、记录表 322096B 全 DIFF）。这看起来像「keyed 密码 → 不可逆」，但做了一次交叉实验（`scripts/probe_deps.py`）：

```
F_X(X) = b9dda2dd…7f63          # 表来自 X，数据来自 X
F_Y(Y) = e1d5a5e7…0c15          # 表来自 Y，数据来自 Y
F_X(Y) = e1d5a5e7…0c15   ← 与 F_Y(Y) 完全相同
F_Y(X) = b9dda2dd…7f63   ← 与 F_X(X) 完全相同
```

**结论：整条管线作为函数与 ticket 无关。** 表是「共轭」的诱饵 —— 每个 lane 的表都被 ticket 派生的同一组置换同时换了标号，前后抵消。所以可以任选一个 ticket（用全 0）把表 dump 下来，得到的 `F` 就是唯一的那台织机。

> 知识点｜共轭诱饵（conjugated decoy）：`T = π ∘ S ∘ π⁻¹`，只要状态也按 π 标号，整体映射不变。识别方法就是**交叉实验**：拿 A 的表跑 B 的数据，看结果跟谁一致。

---

## 5. 正向复刻与求逆

### 5.1 正向（`scripts/loom_model.py`）

`scripts/extract.py` 在 `loom` 入口（`0x403ca0`）把 11 张表 dump 成 `work/tables.pkl`，然后纯 Python 复刻。3 组测试输入与 Unicorn 模拟器**逐字节一致**：

```
0000… -> b9dda2dd81b1dd4faeb4ee26e28940d330017c607c897a9cfd9616c9188f7f63
0100… -> e1d5a5e72d3341cac354760ed2513ac77614bb5586308e1e9550843cc2fb0c15
000102…1f -> b4f6fb8a3e911d9eec1c2430f676565e7f7e3bf9e8341eb7215f542e97d5cdef
```

### 5.2 双射性自检

求逆前先证明每一层都无信息损失：

```
非双射层: [] 共 0
- S 盒：18×32 张 × 256 项，全部是排列
- P 表：16×32 张 × 256 项，全部是排列
- X3：全部为奇数 → 模 256 乘法可逆
- 系数矩阵：32×32 over GF(2^8)，18 个全部满秩（高斯消元可逆）
```

→ 整体是 32 字节上的双射，`target` 有唯一原像，正对应题目说的「the one ticket」。

### 5.3 求逆（`scripts/invert.py`）

反序 `r = 17 → 0`：

1. 若 `1 ≤ r ≤ 16`：先撤该轮之后的置换轮 —— `u = Pinv[out[j]]`，`st[X1[j]] = ((u - X2) * X3⁻¹) mod 256`
2. 再撤 compute 轮 —— `y = Sinv[st] ^ K`，`st = Minv · y`（GF(2^8) 矩阵乘）

```
target: a2eed8873a159a9c1a39b0503668a59093934838aa04adc50d513e82322dae7a
ticket: c6e85f62913915f04f53b7d1a76d5591e0149167f60d431d9f18bfff6ff08cd9
正向回验 == target ? True
随机往返一致: 20 /20
```

### 5.4 踩过的坑：整数乘 vs GF(2^8) 乘

第一版逆推得到 `5b70bda2…a315`，正向回验 `False`、随机往返 `0/20`。分层单测定位到 op4 置换轮：

```
compute round 0 invert ok: True
pass 0 invert ok: False      ← 问题在置换轮
```

原因：op4 里 `state[X1]*X3` 走的是 `imul` + 取 `al`，是**模 256 整数乘**，逆元要 `pow(X3,-1,256)`；而 op2 走的是查 256×256 表的 **GF(2^8) 乘**。同一份代码里两种乘法混用，逆的时候必须分开处理。改完 `20/20` 全过。

> 知识点｜GF 乘 vs 模 256 整数乘：前者无进位、模 `0x11b`；后者普通乘法取低 8 位。识别特征：`MUL[(a<<8)|b]` 查表 = GF；`imul` + `movzx al` = 整数；「系数全为奇数」几乎一定是要当模 256 逆元用。

---

## 6. 拿 flag（双环境验证）

```bash
# 1) Unicorn 模拟器（Windows，无需 Linux）
python scripts/emu.py c6e85f62913915f04f53b7d1a76d5591e0149167f60d431d9f18bfff6ff08cd9
# 2) WSL 原生跑真 ELF
wsl.exe -d Ubuntu-24.04 -- bash -lc \
  "cd /tmp/erebos && ./loom c6e85f62913915f04f53b7d1a76d5591e0149167f60d431d9f18bfff6ff08cd9"
```

两者输出一致：

```
EREBOS / sealed loom
flag{erebos_9c8d2437077c0b8cdf6f3d6400218c793e49e3db5461ea79}
```

错误 ticket 对照：

```
EREBOS / sealed loom
The loom remains silent.
```

提交：

```bash
cd _tools && python -c "from jdxab import Client; print(Client().submit(2, 'flag{erebos_…}'))"
# {'code': 1, 'msg': '恭喜，提交的Flag正确!', 'time': '2026-12-13 12:38:53'}
```

---

## 7. 弯路复盘（都是真的走过的）

| 弯路 | 代价 | 教训 |
|---|---|---|
| 死磕百度网盘（dlink errno 2 / 转存 -62 / 滑块） | ~20 分钟 | 先 `ls` 题目目录，附件常常本地就有 |
| 把 `cands.txt` 里 20 个 hex64 当候选 ticket | 几次模拟器跑批 | `.rodata` 里的 `"loom ledger / spool <hex64>"` 是诱饵字符串，长度对但语义不对 |
| 把 `loom` 尾部 1.17MB 高熵数据当加壳 | 半小时 | `dynsym` 只有 libc 函数、程序从不读自身 → 诱饵；`file` 也没报 UPX |
| 认为「表随 ticket 变化 ⇒ 不可逆」 | 差点放弃 | **做交叉实验**：A 的表 + B 的数据，看结果跟谁一致（§4） |
| 逆推时把 op4 的整数乘当 GF 乘 | 一轮返工 | 分层单测 + 随机往返 20/20 才算数（§5.4） |

---

## 8. 迁移三问

**1. 这题真正的考点是什么？**
「把一台混淆过立即数、表又由输入派生的字节码 VM，还原成一个可逆的 SPN，并证明它的 keyed 外观是共轭诱饵」。考的是 **VM 语义还原 + 双射性证明 + 逐层求逆**，不是爆破。

**2. 换个变体会怎么改打法？**
- 换 S 盒 / 换轮数 / 换 lane 数：本套脚本全参数化（`ROUNDS`、表偏移），改 `extract.py` 的偏移表即可，正向-求逆框架不动。
- 加一层 Feistel 或 non-bijective（有损）压缩：求逆变成求解，得走 z3/angr 或中间相遇 —— 先跑双射性自检决定路线。
- 表真的 keyed（交叉实验不再相等）：题目要么有固定点结构，要么得用「ticket = 表种子」的自指性做定点搜索，成本高一个量级。
- 记录表换成线性 PC（非 PRNG 乱序）：可以直接静态反汇编出「程序」，省掉动态打点这一步。

**3. 下次 30 秒内怎么认出同类？**
`file` 看到「非 PIE + 未 strip + 1MB 出头」→ `objdump` 找 `jmp qword ptr [rax*8+表]` + 一处 `imul ...,0x9e3779b9` → 立刻判定「PRNG 调度 + 混淆立即数的字节码 VM」；随后三步走：**hook 派发点统计 opcode 频次**（认结构）→ **在 VM 入口 dump 全部表**（绕开 setup）→ **交叉实验验是否 keyed**（决定能不能直接求逆）。

# JINDUN

> **归档说明**：本文来自战队本地解题记录（比赛期间完成），已去除学校/队伍/姓名/手机号等个人信息；文中相对路径指原解题工作目录，附件与利用脚本未随本文归档。

> **一句话结论（远程靶机已打通）**：`flag{47ec1f99-5088-414e-8336-5b832f3b96df}`
> —— 自己写一个 wasm 模块，用「grow 后悬垂跨度 + save 块复用」把 `saved[h].ptr` 改成 arena 内任意地址，
> 进而改写能力表 entry 的 generation/perms/class，`export_record` 就吐出 flag。
> 本地自测环境（`docker-compose.yml` 里的值）为 `FLAG{local_test_flag}`。
> 分类：pwn（自定义 wasm 子集解释器 + 自研分配器）｜ 完成：2026-12-13 ｜ 工作目录：`JINDUN/`

## 1. 题目情报

| 项 | 内容 |
|---|---|
| 题目 | JINDUN（金盾信安杯） |
| 分类 | pwn |
| 来源 | 金盾信安杯线上赛 |
| 附件 | `artifacts/jindun.zip` → `host`(PIE, stripped, 35256B) + `ABI.md` + `VERIFY.md` + `example.wat` + `Dockerfile` + `docker-compose.yml` |
| flag 格式 | 本地自测 `FLAG{local_test_flag}`，远程实际是 `flag{...}`（同一份 exploit 通吃，**不看正文内容**） |
| 难度自评 | ★★★☆☆（难点在“没有任何输出通道”时怎么用一个 bit 的 oracle 测内存） |

**题面**：在本地开 JINDUN 的 pwn 环境，拿到 flag。

**初始判断**：`host` 是 x86-64 PIE + stripped，但它不解析 HTTP 也不处理文本，而是吃「uint32_le 长度 + wasm 字节」，
fork 一个子进程跑一次 `run`。这题 90% 的逻辑在宿主自己的「受限 wasm 解释器 + 自研分配器」里，不在常见 libc 堆上——
方向应是**语义层越界**（跨度/能力表/分配器），不是 glibc 的 tcache 套路。

## 2. 一句话结论

`grow()` 用 `alloc(new)+memcpy+free(old)` 实现线性内存扩容，跨度仍指旧块；再 `save()` 一次复用刚 free 的旧块，
stale 跨度就能改写 `saved[h].ptr`，`restore()` 直接把它当绝对地址用 → arena 任意读写 → 伪造能力表 → `OK:FLAG{local_test_flag}`。

## 3. 解题路径（总览）

```text
jindun.zip → [判型: 读 ABI/VERIFY, 反汇编 import 表] → [定位 7 个宿主导入的语义]
   → [发现 grow 的 realloc 语义 + save 持久化 ptr] → [造 wasm 构造器 wa.py]
   → [用 1-bit oracle 探内存: 读失败哨兵 / memsize / 对齐] → [测出 cap=heap+0x600, record=heap+0x800]
   → [伪造 entry 三字段 + export] → flag
        ↓ 弯路：grow 返回值声明错 → REJECT；81KB 模块 → REJECT；按 "FLAG" 文本找 record → 小写 flag 失效
```

| 阶段 | 目标 | 用的东西 | 结果 |
|---|---|---|---|
| 1 | 判型 | `unzip`、`file`、`readelf`、`objdump` | x86-64 PIE，导入表 7 项，语义全在自研解释器 |
| 2 | 破局 | objdump 反汇编 + 手写 wasm 汇编器 `scripts/wa.py` | 找到 grow/save/restore 的 UAF 链 |
| 3 | 提取 | 哨兵 oracle + 盲扫偏移 + `export_record` | `OK:FLAG{local_test_flag}` |
| 4 | 验证 | 两个端口、两种 flag 内容、5 次重复 | 单连接 558 字节模块，全部命中 |

## 4. 关键步骤复盘

### 步骤 1 · 认清“这不是普通 pwn”

- **现象**：`ABI.md` 说导入只有 7 个：`borrow/save/restore/grow/store/load/export_record`，参数全是 `u32`，
  “没有任何导入接受宿主指针”；`VERIFY.md` 说所有校验由自研解释器做，指令白名单不公开。
- **判断**：属于「自定义 VM 语义漏洞」套路——漏洞一定在**宿主导入的实现**里（跨度表、能力表、分配器），
  而不是模块自己能写的线性内存。
- **工具**：`objdump -d -M intel host` + `readelf -x .rodata`。为什么不用 gdb：环境里没有，且不需要单步，
  导入函数都很短（`restore` 只有 ~40 条指令）。
- **命令**：
```bash
unzip jindun.zip -d work/jindun && file work/jindun/host
objdump -d -M intel work/jindun/host | sed -n '/<.*>:/p' | head
```
- **输出（关键行）**：
```text
host: ELF 64-bit LSB pie executable, x86-64, statically linked?, stripped
```
- **解读**：stripped 意味着要靠**导入名表 + 全局变量地址**反推结构；`0x7c80` 起是 7 个 `{name_ptr, nparams, nresults}`，
  `0x7c40` 是并列的函数指针表，顺序一一对应。
- **知识点｜Wasm 宿主 ABI 逆向**：
  - 是什么：题目把「模块能调用的能力」压到 7 个函数，参数全部自己再校验一遍。
  - 为什么这里出现：出题人想让你在**语义层**打洞，避开容易被打崩的真运行时。
  - 怎么认出来：`.wat` 里 `(import "env" "borrow" ...)`，且二进制里能看到字符串 `borrow/save/restore/grow/store/load/export_record` 紧挨着。
  - 常见坑：把 `grow` 当成有返回值（`ABI.md` 写 `grow(delta)` 无返回），注册表里 `nresults=0`，声明成 `-> i32` 直接 `REJECT:signature mismatch`。
- **下一步**：把每个导入的语义读出来，尤其 `save/restore` 和 `grow`。

### 步骤 2 · 读出 UAF 链（三个关键事实）

- **现象**：三个函数的结构一目了然：
  - `save(h)`：`alloc(0x10000)`，写 `{len@0, ptr@8, base@0x10, magic 0x53565031@0x18, off@0x1c}`，再把指针存进 `saved[h]`；
  - `restore(h)`：默认分支 `entry = {ptr=saved.ptr, len=saved.len, off=saved.off, in_use=1}` —— **直接用保存的绝对指针**；
  - `grow(delta)`：`alloc(new) → memcpy(min) → free(old)`，最后才更新 `[0x8398]`(base)/`[0x8390]`(size)/`[0x8380]`(pages)。
- **判断**：`grow` 之后所有旧跨度都成了悬垂指针；而 `save` 的 0x10000 块在 `grow` 之后分配，正好从空闲链表里
  取回刚被 free 的旧线性内存块——于是「模块可控的跨度」和「宿主保存的跨度结构」重叠。
- **工具**：`objdump` 直读，配合自研 bin 表 `0x6980 = [0x20,0x40,...,0x100000]`、heads `0x83c0` 理解分配路径。
- **命令**：
```bash
objdump -d -M intel work/jindun/host | sed -n '/^ *14c0:/,/^ *1530:/p'   # restore
objdump -d -M intel work/jindun/host | sed -n '/^ *1760:/,/^ *18f0:/p'   # grow
```
- **输出（关键行）**：
```text
14f4: mov rcx,QWORD PTR [rdx+0x8]     ; saved.ptr
14f8: mov rdx,QWORD PTR [rdx]         ; saved.len
1505: mov QWORD PTR [rax+0x8],rdx     ; active.len
1509: mov QWORD PTR [rax+0x10],esi    ; active.off
150d: mov DWORD PTR [rax+0x14],0x1    ; in_use = 1
17d2: mov rdi,QWORD PTR [0x8390]      ; old size
17ef: mov rsi,QWORD PTR [0x8390]      ; free(old_base, old_size)
```
- **解读**：`restore` 是「拿回绝对地址」的地方，`save` 是「把绝对地址写进可被 stale 跨度覆写的块」的地方，
  `grow` 是「制造 stale」的地方。三者拼起来就是 read/write-what-where（限 arena 内）。
- **知识点｜realloc 语义与 stale span**：
  - 是什么：`grow` 用「分配+拷贝+释放」模拟 realloc，但重定位后没有回填所有引用旧地址的跨度。
  - 为什么这里出现：ABI 文档明说 “实现为 malloc(new)+memcpy+free(old)”，等于把钥匙递给你。
  - 怎么认出来：`grow` 里同时出现 `call alloc`、`call memcpy`、`call free`，且 free 的参数是「旧 base + 旧 size」。
  - 常见坑：以为 `grow` 只会搬线性内存；其实它 free 掉的是**模块当前线性内存块本身**，谁还指它就谁悬垂。
- **下一步**：写 wasm 汇编器（宿主只认它自己的白名单，pwntools 的 asm 帮不上），先做**无输出**的探针。

### 步骤 3 · 造一个 1-bit oracle（本题最花时间的地方）

- **现象**：模块没有任何输出通道；`export_record` 失败只有定长 `ERR:PERMISSION_DENIED!!`，成功才有 `OK:<flag>`。
  于是所有内存事实只能通过「读成功/读失败」「trap/不 trap」「ERR/OK」三种 1-bit 信号问出来。
- **判断**：把 `load()` 当探针：先往线性内存写哨兵 `0x0BAD0BAD`，再 `load(h,0,n)`；若目标地址不可读，
  宿主**直接返回不拷贝**，线性内存里还是哨兵 → 用 `i32.load` 判读即可。
- **工具**：`scripts/wa.py`（手写 wasm 编码器：`i32.const/load/store/get_local/set_local/call/br_if/block/loop/if`）+ `scripts/dbg2.py`。
- **命令**：
```bash
cd solves/JINDUN && python3 scripts/dbg2.py 0x600 1     # 盲写 heap+0x600 并 export
python3 scripts/dbg2.py 0x600 3                         # heap+0x600 的 8 字节可读吗
```
- **输出（关键行）**：
```text
[*] 455 bytes off=0x600 mode=1
b'OK:FLAG{local_test_flag}\n'
[*] 452 bytes off=0x600 mode=3
b'TRAP:trap: unreachable\n'
```
- **解读**：`mode=1` 命中说明「forge 位置」对；`mode=3` 的 TRAP 说明该地址可读（探针本身可信）。
  把 heap 下界通过「读失败」扫出来（`K = 0x20000..0x60000 step 8`，第一个失败点 +8 即 arena 基址），
  之后所有偏移都相对 heap，**不再依赖 mmap 随机基址的 32 种对齐**。
- **知识点｜无回显场景下的 oracle 化**：
  - 是什么：没有输出通道时，把「会不会失败」当 1 bit，用多次实验编码任意数据。
  - 为什么这里出现：题面刻意把错误信息做成定长且不含地址/内容，逼你做 oracle。
  - 怎么认出来：`ERR` 定长 24 字节、`TRAP` 只有 reason 字符串、`export` 只有成功才回显。
  - 常见坑：把哨兵写在**会被 load 覆盖的前 n 字节之外**，或忘了 `load` 的 `n` 会被 `min(n, span_len, mem_size)` 裁剪。
- **下一步**：定位能力表 entry 与 record，然后伪造。

### 步骤 4 · 伪造能力表 entry，导出 record

- **现象**：`export_record@0x1de0` 的校验只有四条（全在 arena 里可写）：
  `entry.generation == 0x47454e31`、`entry.perms & 1`、`entry.ptr == [0x8168](record)`、`entry.class == 0x43415053`；
  通过后 `send("OK:") + send(record+4, len) + send("\n")`，其中 `len = *(u32*)record ≤ 0x100`。
- **判断**：不需要泄露 flag 内容，也不需要绕过什么加密——把 `cap + h*0x18` 的三个字段写成「合法三元组」即可。
  heap 布局是确定性的（`PH_SEED` 默认 `0x13579bdf`，分配器按 size 分 16 个 bin）：`cap = heap+0x600`、`record = heap+0x800`。
- **工具**：`scripts/wa.py` 的 `STORE/LOAD/EXPORT`；最终脚本 `exploit.py`。
- **命令**：
```bash
cd ~/jindun && FLAG='FLAG{local_test_flag}' PH_PORT=9000 ./host &     # WSL 里起服务
cd solves/JINDUN && python3 exploit.py 9000
```

打远程（同一份模块，只换 host/port）：

```bash
python3 -c 'import sys;sys.path.insert(0,".");from exploit import build_exploit,send;print(send(build_exploit(),host="115.29.237.33",port=53812).decode())'
# -> OK:flag{47ec1f99-5088-414e-8336-5b832f3b96df}
```
- **输出（关键行）**：
```text
[*] module: 558 bytes -> 127.0.0.1:9000
[+] flag = FLAG{local_test_flag}
OK:FLAG{local_test_flag}
```
- **解读**：单次连接、单次 `export_record`、无爆破循环——模块自己先探 heap 下界，再按 entry 签名
  （可读 + `handle==0` + `ptr!=0`）定位能力表，写完三个字段就导出。
- **知识点｜能力表伪造（capability forgery）**：
  - 是什么：句柄表 entry 的元数据（generation/perms/class）存在可写堆上，写它等于给自己发权限。
  - 为什么这里出现：出题人把「检查」和「数据」放在同一个可写 arena，只靠常量 magic 当门禁。
  - 怎么认出来：`export_record` 里出现 4 个立即数常量 + 一次 `and eax,1`，且没有任何解密/签名步骤。
  - 常见坑：`entry.perms` 实际是 `u32`、`class` 在 `+0x14`，用「8 字节 qword 写 `1 | "SPAC"<<32`」一次搞定；
    另外 `entry.generation` 在运行期**不是 0**（`borrow/restore` 会 bump 它），所以别拿「全零字段」当签名。

## 5. 工具与用法清单

| 工具 | 用在哪一步 | 关键参数 | 为什么选它而不是替代品 |
|---|---|---|---|
| `objdump -d -M intel` | 全部逆向 | `--start-address=0x1400 --stop-address=0x1e40` | 二进制 stripped 且静态链接，符号没用；`ghidra` 环境里没有 |
| `readelf -x .rodata` | 找常量/字符串 | — | 一次拿到 `OK:/ERR:/SPAC/PH_SEED` 等全部字面量 |
| `scripts/wa.py` | 造模块 | `Asm()` + `build(code, nlocals=9)` | 宿主只认自己的白名单，`wat2wasm` 产物太大/指令超集 |
| `scripts/dbg2.py` | 1-bit oracle 探针 | `off mode` | 每个假设一次连接，避免相互污染 |
| `exploit.py` | 最终利用 | `port` | 单连接、单 export，不依赖 flag 内容 |

## 6. 知识点地图

| ID | 知识点 | 本题怎么用到 | 一句话原理 |
|---|---|---|---|
| HEAP-REALLOC | 扩容即「分配+拷贝+释放」 | `grow` 之后旧跨度悬垂 | 地址变了但引用没跟着改，指针就悬空 |
| HEAP-UAF | 释放后重用（同尺寸 bin） | `grow` free 的块被 `save` 立刻复用 | 同 size 的 free 块会被下一次同 bin 分配优先取走 |
| VM-CAP | 能力表伪造 | 改 generation/perms/class | 检查项与数据同处可写内存时，检查可被“喂”成通过 |
| ORACLE-1BIT | 无回显下的 oracle 化 | 哨兵 + 读失败判读 | 把“成功/失败”当一个 bit，多次实验编码任意信息 |
| WASM-CTRL | 结构化控制流的标签深度 | `br_if(0)` vs `br_if(1)` | wasm 里 `br N` 的 N 是相对嵌套深度，loop 的标签指向**循环头**（继续），block 的标签指向**块尾**（跳出） |

**展开讲一个（WASM-CTRL）**：wasm 没有 `goto`，只有 `block/loop/if` 三种结构化容器 + `br N`。
`br` 的语义是「跳到第 N 层容器的标签处」，而 **loop 的标签在循环头**（等于 continue），**block 的标签在块尾**（等于 break）。
我一开始在 `block`（内层）里写 `br_if(1)` 想「跳过本轮」，结果 N=1 指向外层 loop 的头 → 死循环，宿主静默把连接关掉，
表现为「模块跑完什么都不返回」，非常像“地址没命中”。改成 `br_if(0)`（跳出当前 block）后立刻出 flag。

## 7. 卡壳与弯路

| 卡在哪 | 当时的错误假设 | 为什么错 | 怎么跳出来 |
|---|---|---|---|
| `grow` 返回值 | 以为能拿到新 base | 注册表 `nresults=0` | 读 `0x7c80` 的 `{name,nparams,nresults}` 三元组，改成无返回值 |
| 模块太大 | 想一次模块里放 512 个候选 | 函数体有大小上限（81KB → `REJECT:bad code body size`） | 分块 / 改用循环 + 运行时计算地址 |
| 找 record | 按正文 `"FLAG"` 特征扫描 | 换个服务端 flag 变小写就扫不到 | 改成「探 arena 下界 + entry 签名」，与 flag 内容无关 |
| forge 打偏 | 以为 `record = cap + 0x180` | 分配器按 bin 取整（0x180→0x400、0x104→0x200），还要对齐 | 用 `export_record` 的 ERR/OK 流当索引，实测 `cap=heap+0x600` |
| entry 签名 | 以为 `generation/perms/class` 初始为 0 | 运行期 generation 被 bump、perms/class 有初值 | 用 `mode=4..7` 四个探针逐字段测，最后只用 `handle==0 && ptr!=0` |
| `br_if(1)` 死循环 | 以为 block 里的 `br_if(1)` 是“跳过” | wasm 的 loop 标签在循环头 | 改成 `br_if(0)` |

**耗时分布**：判型 ~5 分钟 / 破局 ~15 分钟 / 提取 ~8 分钟 / 验证 ~5 分钟。

## 8. 可复用脚本

`exploit.py`（最终利用，输入 `[port]`，输出 `OK:<flag>`）：

```python
a.i32c(0).i32c(0x1000).call(BORROW).lset(0)   # 受害者跨度
a.i32c(0).i32c(0x1000).call(BORROW).lset(1)   # 悬垂跨度 hw（指向 B1）
a.lget(0).call(SAVE)                          # save #1 -> B0
a.i32c(1).call(GROW)                          # base: B1 -> B2，B1 被 free
a.lget(0).call(SAVE)                          # save #2 复用 B1 —— hw 可写 saved[h]
a.lget(0).i32c(0x10).i32c(8).call(LOAD)       # 泄漏新的 mem_base = B2
```

`scripts/wa.py`：wasm 编码器（`i32c/lget/lset/call/drop/unreach/if_/block/loop/br/br_if/memsize/load/store`），
`build(code, nlocals=9)` 生成 `(memory 1)` + `run` 导出，`send(blob, port)` 负责长度前缀与收包。

`scripts/dbg2.py`：单点探针（`off` + `mode`：1=盲写导出，2=签名，3=可读，4=读成功，5=handle，6=ptr，7=perms/class）。

## 9. 同类题迁移

### 9.1 30 秒识别

- 附件里有 `ABI.md/VERIFY.md` + 「导入只有 7 个 u32 函数」→ 这是**语义层 VM 题**，别去调 glibc 堆。
- 响应只有 `OK:/ERR:/TRAP:/REJECT:` 且错误定长 → 出题人在逼你用 **1-bit oracle**。
- 文档写 “实现为 malloc+memcpy+free” → 直接找**重定位后的 stale 引用**。

### 9.2 换变体会怎么改打法

- 如果改成 `PH_SEED` 随机 → 布局不再确定：先 oracle 探 heap 下界，再按 entry 签名（本题已这么写）扫，不依赖固定偏移。
- 如果 `restore` 加了 `base+off` 校验（`PH_WRONG_CLASS`）→ 需要先泄露 heap base 再改 `saved.off`，仍可打，只是多一步取模。
- 如果 `save` 块不复用（比如先 alloc 再 free）→ 换思路打 `free` 的 magic 校验缺失（同 bin pop 不验 magic，可伪造 free-list 指针做 tcache 式投毒）。

### 9.3 下次的第一条命令

```bash
readelf -x .rodata ./host | head -50    # 常量与错误串先到手，再看导入表里谁带指针语义
```

---

**复现步骤（三行）**：

```bash
unzip artifacts/jindun.zip -d work/jindun && cd work/jindun && chmod +x host
FLAG='FLAG{local_test_flag}' PH_PORT=9000 ./host &
cd - >/dev/null && python3 exploit.py 9000      # -> OK:FLAG{local_test_flag}
```

**打远程一行版**（不需要本地环境，模块自带 heap 探测）：

```bash
python3 -c 'import sys;sys.path.insert(0,".");from exploit import build_exploit,send;print(send(build_exploit(),host="115.29.237.33",port=53812).decode())'
# OK:flag{47ec1f99-5088-414e-8336-5b832f3b96df}
```

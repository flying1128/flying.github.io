> **赛事**：2026 第八届“金盾信安杯”网络与数据安全大赛 · Pwn
> **来源**：线上公开 WriteUp（@Shen）· <https://mp.weixin.qq.com/s/KQtdEbSYcKICrlyq_ak9ew>
> **归档说明**：按题目拆分排版，仅调整标题层级并移除外链图片；原文 flag 已脱敏，保持 `flag{已脱敏}` 原样。

# JINDUN

题目模型

题目接收一个 Wasm 模块，并交给自研解释器执行。服务端通过环境变量向宿主注入一条 Flag 记录，普通输出不会包含它；只有调用 `export_record()` 并通过完整能力检查，宿主才会把记录返回。

解释器自身没有现成 Wasm runtime，因此先要恢复宿主逻辑。静态分析可取得 `PT_LOAD` 段和 `.rela.plt`；用 Unicorn 只替换 libc 导入，再让真实指令处理模块，即可复现单连接执行环境。

这样做有两个作用：
- 可以在隔离执行环境中反复验证自定义模块；
- 可以在每一步观察能力表、跨度描述符和宿主堆的变化。

记录检查条件

能力表有 16 项，每项大小为 0x18。初始化完成后，目标记录指向一块已经包含 Flag 的内存，magic 为：

```
SPAC
```

`export_record()` 还要求：

```
generation == "1GEN"
perms & 1 != 0
```

这两个字段位于记录对象附近，所以最终只需要宿主堆上的一次准确写入。

grow 与 restore 的 UAF

`borrow` 返回跨度句柄，`save` 把跨度持久化，`grow` 扩展线性内存。解释器中的 grow 实现为：

```
new_mem = malloc(new_pages);
memcpy(new_mem, old_mem, old_size);
free(old_mem);
```

但 `restore()` 使用的是保存跨度中已经记录的绝对指针，没有重新验证该指针是否仍然有效。

于是产生：

```
borrow -> save -> grow -> restore
```

的 UAF。更巧的是，`save()` 会分配 0x10000 字节，与新线性内存的 64 KiB 大小属于同一分配类别，能够复用刚释放的 `mem0`。残留跨度描述符因此可以被旧内存中的数据覆盖。

不确定距离的处理

宿主记录与 `mem0` 的距离包含 ASLR 低 16 位和 `PH_SEED` 扰动，不能硬编码。脚本按 0x10 步进枚举候选地址，每一步只做只读检查：

```
for candidate in possible_addresses:
    if read_u32(candidate + 0x14) == 0x43415053:
        write_u64(candidate + generation_offset, desired_bits)
        export_record()
```

命中 `SPAC` 之后，再把 generation 和 perms 一次改成合法值。

构造模块

解释器支持的指令是白名单子集，没有 `memory.grow`、`call_indirect` 等高级指令。白名单和跳转表需要从解释器分发逻辑中恢复。

Wasm code 段的 locals 编码也有一个容易踩坑的地方：要写成“局部变量组数”，每组再写 `(count, type)`；如果直接写总数，解释器会判定出现非 i32 local。

最终 POC 只有 306 字节。随机化多组 mmap 地址、PH_SEED 和不同长度 Flag 后，均能一次命中。

脱敏 Flag：

```
flag{已脱敏}
```

> **赛事**：2026 第八届“金盾信安杯”网络与数据安全大赛 · Pwn
> **来源**：线上公开 WriteUp（@Shen）· <https://mp.weixin.qq.com/s/KQtdEbSYcKICrlyq_ak9ew>
> **归档说明**：按题目拆分排版，仅调整标题层级并移除外链图片；原文 flag 已脱敏，保持 `flag{已脱敏}` 原样。

# PAC

ARM64 PAC 环境

题目运行在 aarch64 裸机 harness 上，通过串口接受：

```
NEW / SET / DEL / RUN / PEEK / POKE
```

共有 8 个 task slot。每个槽保存 PAC 签名后的跳板、modifier、argv、magic 与 cookie。RUN 会执行：

```
blraa authenticated branch
```

返回后进行 XPAC，并检查真实目标地址的首条指令为 `bti c`。

exporter 槽被设计为只能在受限 domain 中调用。直接 RUN 会输出 `export denied`。

越界索引

漏洞位于 PEEK 与 POKE。程序先把 64 位索引加 0x40，再判断是否不超过 0x80：

```
ok = (uint64_t)(idx + 0x40) <= 0x80;
```

这个写法允许负数通过。随后目标地址检查又只要求不低于 slot 数组起点，因此负索引可以访问 slot 元数据。

复制 exporter 能力

利用步骤：
- 用 NEW 创建 e0 exporter 槽，系统给出合法的 `pacia(0x40001080, T)`；
- 再创建普通槽 slot1，并把 magic 设为 `XCAP@`；
- 使用 PEEK 读取 exporter 的 PAC 指针与 cookie；
- 使用 POKE 把二者复制进普通槽；
- RUN slot1。

RUN slot1 时，系统依据槽类型认为它是普通槽，所以用 domain 0 调用。PAC 校验此时仍能通过，因为普通槽与 exporter 槽的 modifier 都是 `T`。认证后的真实地址为 `0x40001080`，也满足 BTI。

本质上是把 exporter 的“入口证书”复制到了安全检查更宽松的槽中，造成类型检查与权限域不一致。

脱敏 Flag：

```
flag{已脱敏}
```

---

## 四、Reverse

Reverse 部分使用了多种混淆方式：伪造符号、自修改 VM、无节头 ELF、字节码加密与多层数据拼接。共同思路是先找真正的控制流，再确认哪些数据只是诱饵。

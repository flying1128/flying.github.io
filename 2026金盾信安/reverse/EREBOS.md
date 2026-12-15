> **赛事**：2026 第八届“金盾信安杯”网络与数据安全大赛 · Reverse
> **来源**：线上公开 WriteUp（@Shen）· <https://mp.weixin.qq.com/s/KQtdEbSYcKICrlyq_ak9ew>
> **归档说明**：按题目拆分排版，仅调整标题层级并移除外链图片；原文 flag 已脱敏，保持 `flag{已脱敏}` 原样。

# EREBOS

识别真实代码

`loom` 文件约为 1.2 MB，但真正的 `.text` 只有 0x36e6。末尾约 1.17 MB 包含伪造的 Go/Rust 符号、ledger 字符串和 20 个互调函数。直接从字符串或符号入手会被大量无效信息干扰。

程序只导入文件 IO 和 `memcmp`。SHA-256、HMAC、ChaCha20 与 GF(256) 运算均为自实现。

输入要求恰好 64 个十六进制字符，即 32 字节 ticket。

初始化

ticket 输入后，splitmix 风格 PRNG 生成：

```
GF(256) 乘法表
字节置换
S 盒
20131 条 VM 记录
```

这些表都与 ticket 相关，表面上看每一格输入都会产生完全不同的程序。

执行结构

主流程处理 34 块，每块 32 字节，总输入流长度为 1088 字节。每轮包含两种结构：
- 大轮：32×32 GF(256) 线性层，再应用 32 个 8-bit S 盒；
- 小轮：字节置换、奇乘数仿射和 S 盒。

两种轮都是双射。S 盒是置换，线性矩阵在 GF(256) 上可逆，奇乘数在 256 上也有逆元。

为什么可以反推

虽然每一轮的参数由 ticket 决定，但 34 轮复合后的 check 映射与 ticket 无关。逐轮随机化在复合中形成共轭抵消，因此任选一个 ticket 初始化，dump 出完整上下文即可。

逆过程依次为：

```
逆 S 盒
乘逆元
反向字节置换
GF(256) 高斯消元
```

对 `target.bin` 反向执行 34 轮，可得到唯一初始状态，并恢复 ticket。

密钥派生与校验

得到执行流后：

```
K = SHA256(stream)
enc_key = derive("LOOM/enc/v1", ticket, K, target)
mac_key = derive("LOOM/mac/v1", ticket, K, target)
```

程序先比较 check 与 target，再验证 HMAC-SHA256 尾部，最后使用 ChaCha20 counter=1 解密 vault。三个阶段形成互相约束的验证链。

脱敏 Flag：

```
flag{已脱敏}
```

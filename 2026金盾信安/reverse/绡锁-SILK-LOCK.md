> **赛事**：2026 第八届“金盾信安杯”网络与数据安全大赛 · Reverse
> **来源**：线上公开 WriteUp（@Shen）· <https://mp.weixin.qq.com/s/KQtdEbSYcKICrlyq_ak9ew>
> **归档说明**：按题目拆分排版，仅调整标题层级并移除外链图片；原文 flag 已脱敏，保持 `flag{已脱敏}` 原样。

# 绡锁（SILK-LOCK）

APK 的 Java 部分只负责加载 native 库，三级核心校验全部位于 `libsilkcore.so`。

第一级：迷宫路线

`maze.pack` 的 magic 为 `MZ13`。对每个 room 做轮转和异或，可解出四张 9×9 地图。

邻居顺序固定为：

```
R, D, L, U
```

对四张图依次做 BFS，将路线编码为字节，再经过自定义 32 位哈希：

```
witness = 0x9870c351
```

第二级：自修改 VM

`stage1.vm` 包含 16 个自修改块。每块的 HMAC 密钥流材料为：

```
"S1N3" || witness || ebx || block_id || r15
```

块与块之间还会用上一块的 `ebx` 改变密文异或与偏移。只要 witness 或 VM 状态有一个错误，第 0 块 CRC 就会失败。

块内 10 条指令使用 keyed permutation 映射 opcode，操作 8 个 key，并更新 `ebx/r15`。执行结束后得到 8 个 key 和：

```
ebx = 0x6e149606
```

第三级：约束流

`stage2.vm.enc` 用 `"S2N4"` 派生密钥流解密。明文头部带有 SHA-256 校验，通过后得到 83 条 S2V5 约束。

约束分四类，模数分别为：

```
257
257
4099
4093
```

后两类如果误当模 257 处理，会直接变成不可满足系统。把 24 个 nibble 作为未知量交给 z3，求解即可恢复下一阶段输入。

双重验证

最后用 Unicorn 仿真 native 中的两段逻辑：

```
0x6980：8 轮 96-bit SPN seal
0x4c20：完整 native verify
```

seal 用于生成中间验证值，verify 则作为最终 oracle。正确 Flag 返回 1，修改任意一位或全零输入都返回 0。

脱敏 Flag：

```
flag{已脱敏}
```

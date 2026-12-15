> **赛事**：2026 第八届“金盾信安杯”网络与数据安全大赛 · Web
> **来源**：线上公开 WriteUp（@Shen）· <https://mp.weixin.qq.com/s/KQtdEbSYcKICrlyq_ak9ew>
> **归档说明**：按题目拆分排版，仅调整标题层级并移除外链图片；原文 flag 已脱敏，保持 `flag{已脱敏}` 原样。

# 页影（PageShadow）

题目模型

服务是一个 PHP 8.2 审计快照台，支持导入和导出 `.snap`。导出的文件看起来是二进制快照，实际内容是 PHP 序列化对象，对象链为：

```
App\Core\Snapshot
  -> Exporter
    -> App\Storage\Path
```

`Snapshot` 保存 `Exporter`，`Exporter` 保存目标 `Path` 与待写入缓冲区。`Path` 负责把 base 与 relative 组合成最终写入目标。

导入接口直接执行 `unserialize()`，之后仅通过 `instanceof` 判断对象类型。`instanceof` 只确认对象属于预期类，并不会限制对象内部属性的值，因此可以完整控制 base、relative 和 buffer。

从对象注入到文件写入

`Path` 会删除 relative 中的 `..`，所以没有必要尝试穿越到系统其他目录。Web 根目录下的 `uploads` 是稳定可写目录，只要能够指定写入名称和内容，就已经足够。

可以按下面的对象关系构造序列化数据：

```
Snapshot.exporter
  target.base     = /var/www/html/uploads
  target.relative = 目标文件名
  buffer          = 写入内容
```

对象中的属性名带有 `\0Class\0property` 形式的私有属性前缀，长度字段也必须与字符串字节数严格一致。PHP 序列化对象只要出现一个长度错误，整个反序列化就会失败。

恢复 PHP 执行

上传目录关闭了 PHP 引擎，`.php` 文件只会按静态文件返回。先写入 `.htaccess`，把自定义扩展重新绑定到 PHP handler：

```
AddHandler application/x-httpd-php .pwn
php_flag engine on
```

再写入一个 `.pwn` 验证执行。WAF 会过滤包含 `$_GET`、`$_REQUEST`、`getenv`、`file_get_contents` 等敏感字符串的内容，但题目允许的命令是固定的，因此可以使用反引号执行命令，避免出现这些过滤词。

拿到 `www-data` 后，下一步是寻找提权面。

SUID PATH 劫持

枚举 SUID 程序可发现 `/usr/local/bin/ps-stamp`。该程序以 root 身份运行，内部执行：

```
execlp("gzip", "-9", "-f", dst);
```

问题在于：
- 使用 `execlp`，没有指定 `/usr/bin/gzip` 的绝对名称；
- 调用前没有降低有效 UID。

如果把一个名为 `gzip` 的脚本放进可写目录，并把该目录放到 `PATH` 首位，`ps-stamp` 就会执行攻击者脚本。

脚本头必须使用：

```
#!/bin/bash -p
```

`-p` 会阻止 bash 丢弃已经获得的 euid。若使用 `#!/bin/sh`，dash 可能主动降低权限，导致复制 `/flag` 失败。

最终脚本由 root 权限复制 Flag，并设置可读权限，再从 Web 目录读取。

```
PHP 对象注入
-> 自定义扩展恢复 PHP
-> 获得 www-data
-> SUID 程序不安全搜索可执行文件
-> euid=0
```

脱敏 Flag：

```
flag{已脱敏}
```

---

## 三、Pwn

Pwn 题分别覆盖了经典 glibc 堆利用、自研 Wasm 解释器和 ARM64 PAC。三道题都要求先把程序内部的数据结构理解清楚，再寻找单次越界、UAF 或状态混淆。

# svc_daemon 协议与攻击面（静态逆向结论）

> **归档说明**：本文来自战队本地解题记录（比赛期间完成），已去除学校/队伍/姓名/手机号等个人信息；文中相对路径指原解题工作目录，附件与利用脚本未随本文归档。

二进制：`pwn/android/work/rootfs/system/bin/svc_daemon`（aarch64 PIE，19064B，安卓 bionic，链接 FORTIFY）
反汇编：`solves/android/work/daemon.asm`（objdump -d，2678 行）。字符串 xref 已定位到每条命令分支。

## 1. 启动与监听
- `socket(AF_UNIX, SOCK_STREAM)` → `unlink/bind/chmod/listen` on `/dev/socket/svc.sock`（0x3088/0x30e8/0x3198 引用），`accept4` 循环。
- 打开 `/dev/svc_dev`（`[svc_daemon] open(%s) failed`），fd 存全局 `[0xb000+...]`；启动时 `MK` 出一批 slot 并逐个 seal（`[svc_daemon] vault initialized (%d sealed entries)`、`[svc_daemon] seal entry failed: %s`）。
- 每条连接：读一行（上限 0x10000，超长回 `ERR line_too_long`，行缓冲 `malloc`/`free`），`strtoul` 解析参数，命令分发在 0x32f0–0x3460（一串 `strcmp`）。

## 2. 命令表（字符串地址 → 处理块）
| 命令 | 语义 | 关键代码/输出 |
|---|---|---|
| `PING` | 存活 | `OK PONG` @0x3284 |
| `PEER` | 对端身份 | `OK uid=%u gid=%u pid=%d` @0x3470（getsockopt SO_PEERCRED） |
| `INFO` | 驱动/全局统计 | `OK pid=%d driver_ver=0x%x active_slots=%u total_ops=%llu nonce=0x%llx live=%llu staged=%llu` @0x34cc |
| `LIST` | 列 slot | `SLOT %u key=%s len=%u flags=0x%x` / `OK LIST active=%u` @0x3544 |
| `AUDIT` | 驱动审计环 | `REC seq=%llu cmd=%s slot=%u err=%d` / `OK AUDIT count=%u` @0x35dc |
| `PUT <stage> <hex>` | 往 stage 写 hex | 长度检查 + hex 解码，`OK PUT stage=%d len=%u inner=%u` @0x37ec；错误 `ERR bad_len` / `ERR bad_type` |
| `BLOB <stage>` | 取 stage 内容 | `OK BLOB %zu` @0x3b3c（回包前把长度写全局 `[0x73f8]`） |
| `MK <n>` | 创建/绑定 slot 对象 | `OK MK %d` @0x3908；`ERR bad_idx`（n≥0x40）@0x3950；`ERR mk_failed` @0x3a80 |
| `GIVE <a> <b>` | 把对象 a 交给 b | `OK GIVE %lu ` @0x38ac；数据用 `malloc(0x10000)` + hex 解码 |
| `PEEK <obj>` | 读 slot（ioctl 0xc408530c RESTORE） | `OK PEEK %lu ` @0x3c54，回包用 hex/raw 两种编码 |
| `DROP <obj>` | 删除对象 | `OK DROP %lu` @0x3cf8 |
| `BLIT <obj> <off> <mode> <len>` | 调 ioctl 0x4410530d（KEYOP） | `OK BLIT %lu off=%lu mode=%lu len=%lu` @0x3ec0；错误 `ERR bad_args`/`ERR bad_stage` |
| `DUMP <obj> <len>` | 调 ioctl dump | `OK DUMP %lu %lu ` @0x4574，`ERR ioctl_dump %s` |
| `SEED <obj>` | 用 /dev/urandom 填充 | `OK SEED %lu %zu` @0x4744 |
| `REF/UNREF <n>` | 引用计数 | `OK %s %lu %d` @0x43c4；`ERR bad_obj` @0x4400 |
| `QUIT` | 断开 | `OK BYE` @0x3f5c |

## 3. 守护进程对象表（.bss 0xb408，64 项）
```
struct dobj {
  +0x00 u32 (类型/状态)
  +0x08 u32 refcount          ; REF++ / UNREF-- ; 归零才释放
  +0x0c u32 idx               ; 驱动 slot 号（直接塞进 ioctl 请求的第 0 个 u32）
  +0x10 u64 size              ; 驱动返回的 len（ioctl 时夹到 0x400）
  +0x20 void *buf             ; calloc(1, size) 的堆块（BLIT/PEEK 的数据源）
  +0x28 u64 buflen
  +0x30 u64 (释放前清零)
};
```
- `get_obj(idx)` @0x4b0c：`idx>=0x40 → NULL`。
- `ref/ref_put` @0x4a34/0x4a64：按 idx 查表，refcount 0→free(buf)+free(obj)，并对全局 live 计数 `[0xb6c8]` 减一。
- `stage_write` @0x4b94：先检查全局 stage 表 `[0xb608,0xb610,...]`（12 个指针，全部非空才继续），再用 `memcpy(dst, obj->buf, min(obj->buflen,len))`。

## 4. 关键：BLIT → 驱动 KEYOP 的越界写（**本次找到的实质漏洞**）
BLIT 处理块 0x3d48–0x3ee0：
```
x8 = arg1 (off) ; if (x8 > 0x3f) -> ERR bad_args
x26 = arg2? len ; if (x26 >= 0x401) -> ERR bad_args
req = calloc(1, 0x410)
req[0x00] = obj->idx          ; driver idx
req[0x04] = off               ; **客户端可控，0..0x3f**
req[0x08] = mode              ; **客户端可控，只允许 2 或 3**
req[0x0c] = len               ; ≤0x400
memcpy(req+0x10, obj->buf, min(len, obj->buflen))
ioctl(devfd, 0x4410530d, req) ; driver KEYOP
mode==3 -> 走 0x3e7c 分支（ioctl 后再输出）；mode==2 -> 0x3df8
```
驱动里 KEYOP 的 op 值直接等于 mode：
- mode 2 → 驱动 op2 @0x1b54：`memcpy(kobj+0x20+off, user, len)`，**off 完全无检查**、len≤0x400；
- mode 3 → 驱动 op3 @0x18dc：`x1=*(kobj+0x10); if(!x1) -ENOENT; memcpy(x1+off, user, len)`（初始 `*(kobj+0x10)` 为 0，所以正常调用永远失败）。

kobj 只有 0x100 字节（头 0x20 + data 0xe0）。daemon 把 off 限到 0x3f 显然是想防“往回写”，但**没防“往前溢出”**：
```
写区间 = [kobj+0x20+off, kobj+0x20+off+len)
off=0x3f, len=0x400  ->  kobj+0x5f .. kobj+0x45f  （越过本对象 0x35f 字节，覆盖后 3~4 个 kmalloc-256 对象）
```
相邻对象（kmalloc-256）里可被覆盖的关键字段：
- 相邻 **kobj**：`+0x10 ext 指针` → 之后 `BLIT <该 slot> 0 3 len` 就变成 `memcpy(ext, user, len)` = **任意地址写**（off≤0x3f、len≤0x400）；
- 相邻 **entry**（驱动 struct entry，0x100）：`+0xf8 data 指针` → GET/PEEK 类读变成**任意地址读**；`+0xf0 flags`、`+0x0 len` 可控。

## 5. 待验证/仍缺
1. `MK` 与驱动 slot 的对应关系（dobjs[idx].idx 是否等于 MK 的参数）；
2. 哪些命令能触发 GET（0xc0f85303）以便用被污染的 `entry->data` 做读泄漏；DUMP 用的是哪个 ioctl；
3. 堆布局：kobj/entry 都是 kmalloc-256，但内核开了 `CONFIG_RANDOM_KMALLOC_CACHES`（模块引用 `random_kmalloc_seed`），同一 cache 的分配顺序随机化，需要真实环境喷/探；
4. SELinux：`/dev/svc_dev` 标 `svc_device`、shell 域是否被 allow 需解 sepolicy 二进制；设计上 daemon 存在就是为了代理 ioctl，所以 uid=2000 的正路是 `/dev/socket/svc.sock`。
5. 拿到实例后：`nc`/socat 连不上 unix socket，需要在 guest 内用自带 `toybox nc -U /dev/socket/svc.sock` 或写个小客户端；本仓库 `scripts/svc_client.py` 是同一协议的 PC 端实现，可粘到 guest 里跑。

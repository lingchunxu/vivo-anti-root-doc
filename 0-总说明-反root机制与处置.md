# zc 反 root 机制与处置（总说明）

适用：vivo PD2338 / V2338A（iQOO Neo9，SM8550）· 内核 `5.15.197-gc6c99cf1cdc5-dirty`（boot/vendor_boot 固件 CP2A.260605.016）
设备系统：PD2338_A_17.3.7.3.W10.V000L1 · Android 17 / OriginOS 7

本目录汇总 zc 各方案（方案一 relink / 方案二 Kernel Elevate / 方案三 CVE-2026-99235 / 方案四 CVE-2026-97935）所面对的本机反 root 机制、实测数据、处置方法与已知风险。

---

## 一、本机反 root 由哪几部分组成

| # | 组件 | 位置 | 作用 | 处置 |
|---|---|---|---|---|
| ① | `hooks_defend.ko` | vendor_boot ramdisk `lib/modules/` | 7 个 kprobe 门 | 逐个查桶清 `pre_handler`（方案四）/ 由 `mkmod --kpbucket` 清（方案一）/ hdpatch.ko（方案二、三） |
| ② | `vr.ko` | vendor_boot ramdisk `lib/modules/` | - | kernel - |  / detect() 检测非授权 root | 清 `__tracepoint_sys_exit->funcs`（方案二、三、四）/ vrpatch.ko 把 detect 改 `mov w0,#0; ret`（方案二、三） |
| ③ | `module_notify_list` | 内核数据 | 模块加载通知链（module notifier） | 把 `module_notify_list + 0x40`（head 指针）写 0 |
| ④ | `selinux_state.enforcing` | 内核数据 | SELinux 强制模式开关 | 临时写 0 开 permissive 窗口，完成后写回 1 |
| ⑤ | `kptr_restrict` | 内核 sysctl | 内核地址隐藏 | 方案二/三：写 0；方案四：私有 mount ns 绑 dummy 文件 + 生成 live kallsyms，不用动真值 |
| ⑥ | vivo 看门狗 | - | `Enforcing=0` 持续几秒 → 硬复位 | 窗口内只做必要工作，模块 Live 后立即恢复 Enforcing |

---

## 二、hooks_defend.ko：本机实测 7 个 kprobe 门

用 payload 同款 tracefs 只读原语（`p:zckr __arm64_sys_getpid wN=@0xADDR`）读 `kprobe_table` 全部 64 个桶，实测本机 67 个活跃 kprobe，其中 hooks_defend 占 **7 个节点**（分桶与内核 `hash_64(addr, KPROBE_HASH_BITS=6)` 公式全部自洽）。
扫描当时设备由方案三加载着，`load_module` 那一个的 `pre_handler` 已被清成 0，其余 6 个非零（故扫描输出统计 `hd=6`）：

| 目标函数（静态地址） | kprobe 桶 | 作用 |
|---|---|---|
| `load_module` `0xffffffc0082dd8b0` | 28 | 模块加载拦截（最核心的一门） |
| `kallsyms_open` `0xffffffc0082e84a0` | 4 | 读 /proc/kallsyms 时隐藏内核地址 |
| `modules_open` `0xffffffc0082e654c` | 44 | 读 /proc/modules 时隐藏模块信息 |
| `module_sect_read` `0xffffffc0082e485c` | 5 | 读 Module sections（.text 等）时隐藏 |
| `kprobe_seq_start` `0xffffffc00832c8f4` | 32 | 读 kprobe_events 时隐藏 |
| `proc_dointvec_minmax_sysadmin` `0xffffffc008170458` | 15 | 写 kptr_restrict 等 sysctl 门 |
| `write_enabled_file_bool` `0xffffffc00832c344` | 23 | 写 module enabled 文件门 |

**注**：`vr.ko` 名下 0 个 kprobe（只有 init 期的占位与 `initcall_finish` tracepoint 注册）。

### hooks_defend.ko 模块指纹

| 项 | 值 |
|---|---|
| 文件大小 | 70224 B（vendor_boot 解出的 `lib/modules/hooks_defend.ko`） |
| srcversion | `A20FCD7A69D932B2BF0FCC2` |
| vermagic | `5.15.197-gc6c99cf1cdc5-dirty SMP preempt mod_unload modversions vivo aarch64` |
| `module_core_base_off` | `0x180` |
| `hd_store_off` / `hd_off2` / `hd_off3` | `0x9e4` / `0x8a8` / `0xb20`（指令 `b9000100` `str w0,[x8]`） |
| `hd_expect*` | `0xb9000100`，回跳 `0x17ffffe8` / `0x17ffffe6` |

### kprobe 结构体偏移（本机 BTF）

| 字段 | 偏移 |
|---|---|
| `hlist` | `0x0`（桶链表 next） |
| `addr` | `0x28` |
| `pre_handler` | `0x40` |
| `post_handler` | `0x48` |

桶号公式（`kernel/kprobes.c`）：`bucket = (addr * 0x61C8864680B583EB) >> 58`，`KPROBE_HASH_BITS=6`（64 个桶）。

---

## 三、vr.ko：实测只挂 initcall_finish，不在 sys_exit

| 项 | 值 |
|---|---|
| 文件大小 | 389952 B（vendor_boot 解出的 `lib/modules/vr.ko`） |
| srcversion | `638A035334C256C3A38393E` |
| vermagic | 同上 |
| `vr_detect_off` | `0x2ecc`（detect 函数：读 `current->cred+0x14`（euid）判定非授权 root） |
| `vr_cred_off` | `0x9fc` |
| tracepoint | 反汇编 `.init.text+0x19f8`（名称比较）与 `+0x1a50`（匹配 `__this_module` 后自注销）确认：只按名字匹配 **`initcall_finish`** |
| kprobe | 静态反汇编里有 1 个 `register_kprobe` 调用点（`kp.addr` 由运行时符号解析得到，`pre_handler` 在 `.text+0x3cd0`）；**但本次实测枚举 0 个** —— 与它在 `initcall_finish` 回调里自注销（`tracepoint_probe_unregister` 后清指针）一致 |

### 各方案的处理差异

| 方案 | vr 处置 |
|---|---|
| 方案二（Kernel Elevate） | `vrpatch.ko` 把 detect 改成 `mov w0,#0; ret`（+ cred 深检查同样改）+ payload 清 `__tracepoint_sys_exit->funcs` |
| 方案三（CVE-2026-99235） | 同方案二（`cve99491-ke` 内建，同 `vrpatch.ko`） |
| 方案四（CVE-2026-97935） | 在写 cred uid 之前清 `__tracepoint_sys_exit->funcs`（`symbol.sys_exit_tracepoint + gate.vr_funcs_off(0x40)`）；不加载 vrpatch.ko |

> 说明：方案四清的是 `__tracepoint_sys_exit->funcs`（native tracepoint 空表是合法状态，调用方先 `ldar` 再 `cbz` 跳过），对 vr 当前挂在 `initcall_finish` 的现局属冗余但安全。

---

## 四、module notifier 与三道门（方案一/二/三/四共用的思路）

### 三道门（方案一、二、三）

| 门 | 位置 | 清除方法 | 判定 |
|---|---|---|---|
| ① kprobe pre_handler | `load_module` 所在桶 | 算桶 → 读链 → 写 0 到 `node+0x40` | `init_module(junk)` 返回 `ENOEXEC(8)` = 开了 |
| ② 符号解析 | 内核查表 | 自己把 UND 符号绑 `SHN_ABS` + 正确 CRC | 由 `mkmod` / `fix_ksu.py` 完成 |
| ③ notifier 链 | `module_notify_list + 0x40` | 写 0（读回确认 0） | 回读为 0 |

### 方案四：kprobe 门 = 7 个全部清

方案四代码 `clear_kprobe_gates()` 现在遍历 7 个目标符号（`symbol.load_module`、`symbol.kallsyms_open`、`symbol.modules_open`、`symbol.kp_module_sect_read`、`symbol.kprobe_seq_start`、`symbol.proc_dointvec_minmax_sysadmin`、`symbol.write_enabled_file_bool`），各自算桶、沿 hlist 遍历、对 `addr` 匹配的节点把 `pre_handler` 写 0，日志 `GATE_KP <label> seen=... cleared=...` 与汇总 `GATE_KPROBE_DONE cleared=N`。

> `symbol.kp_module_sect_read` 是地址键（改名是为了不与字符串键 `symbol.module_sect_read` 重名）。

---

## 五、SELinux / 看门狗 / permissive 窗口

- `Enforcing=0` 持续几秒 → vivo 看门狗**硬复位**（不是普通 panic，ramoops/pstore 为空，bootreason 为 `HARD_RESET/PS_HOLD`）。
- 方案一/二/三不从全局改 `selinux_state` 开窗（早期改 `selinux_state - 6` 会破坏 `sel_netport_hash`，port-255 bind 直接 panic）；方案二/三走 AVC 节点 flag（`avc_flags=0x1c` 写 1 置 permissive 决策，让 `setenforce 0` 被放行），由 payload 内 watchdog 在模块出现后立即 `setenforce 1`。
- 方案四直接把 `selinux_state.enforcing`（偏移 0x0）写 0 开窗，因为需要全 caps 来做后续写：
  - 4.10.4 把耗时步骤（生成 61 万行 live kallsyms、写 kptr dummy、解析 ksud 路径）**移到清 enforcing 之前**（`endgame_prepare()`）；
  - 窗口内只剩 `setup_view_ns()` + `ksu_late_load()`；
  - 父进程 50ms 轮询，`module_live()` 一成立立刻 `restore_enforce_once()`（恢复重试 8 次，20~50ms 间隔；成功后强制 `tracing_on=0`）；
  - `safe_park()` 里若 `enforcing != 1` 也先尽力恢复再驻留（避免把 Permissive 留给看门狗）。

---

## 六、kptr_restrict 与私有 mount 视图

- 方案一/二/三：直接写 `kptr_restrict=0`（方案二 `hdpatch.ko` 把 hooks_defend 的 kptr 恢复 store 改成 `str wzr,[x8]`，防它把 kptr 写回 2）。
- 方案四：**不动真值**。`endgame_child` 在私有 mount namespace 里：
  1. 用静态 kallsyms + slide 生成 live kallsyms 文件（`path.ksyms_live`）；
  2. 写一个内容为 `2` 的 dummy `kptr_restrict`（`path.kptr_dummy`）；
  3. `unshare(CLONE_NEWNS)` + `mount --make-rprivate /` 后把两者 **bind-mount** 到 `/proc/kallsyms` 与 `/proc/sys/kernel/kptr_restrict`；
  4. `ksud late-load` 读到的就是"带地址的 kallsyms + kptr=2"。

> 私有命名空间里的 bind mount 不会影响系统其他进程（包括管理器）读 `/proc/kallsyms`。

---

## 七、实测数据（本机）

### 只读扫描（4.10.4 排查时）

- `kprobe_table` 64 桶全量枚举：**67 个活跃 kprobe**，其中 hooks_defend **7 个节点**（1 个 pre_handler 已为 0，故非零 handler 计 6）、vr **0**。
- 7 个目标函数名解析为：`load_module` / `kprobe_seq_start` / `proc_dointvec_minmax_sysadmin` / `write_enabled_file_bool` / `module_sect_read` / `kallsyms_open` / `modules_open`。
- 分桶与 `hash_64` 公式：`load_module`→28（`0xffffffdee98dd8b0`），其余 6 个依次 4/5/15/23/32/44 等，全部一致。
- 扫描方式：`kprobe_events` 写 `p:zckr __arm64_sys_getpid wN=@0xADDR`（最多 8 个地址/次），读 `trace` 的 `zckr:` 行取 `wN=` 十六进制；用完 `-:kprobes/zckr` 删探针、`tracing_on=0`，**全程只读，未改任何内核数据**。

### 安全窗口与写入

- 非 8 字节对齐 `stadd`：SM8550 支持 LSE2，实测（用户态强制 `stadd`）4 字节对齐地址**不 fault**；内核 `tracing_map_update_sum` 反汇编确认 `stadd x2,[x8]`。
- `cred` 偏移（本机 BTF）：uid `0x4`、suid `0xc`、euid `0x14`、fsuid `0x1c`、securebits `0x24`、cap_prm `0x30`、cap_eff `0x38`、cap_bset `0x40`。
- `selinux_state` 字段（BTF）：enforcing `0x0`、checkreqprot `0x1`、initialized `0x2`、policycap `0x3`；结构体总大小 `0x88`。

---

## 八、各方案反 root 处置速查

| 项目 | 方案一 relink | 方案二 Kernel Elevate | 方案三 CVE-2026-99235 | 方案四 CVE-2026-97935（默认） |
|---|---|---|---|---|
| 模块加载门（load_module kprobe） | 清 kprobe 桶 | payload 清 | payload 清 | 清（含在 7 个里） |
| hooks_defend 其他 6 个 kprobe | 未单独处理 | hdpatch 旁路 | hdpatch 旁路 | **4.10.4 起逐个清** |
| module notifier | 清 `+0x40` | 清 | 清 | 清 |
| vr.ko | 不处理 | vrpatch + 清 sys_exit funcs | vrpatch + 清 sys_exit funcs | 清 sys_exit funcs |
| kptr_restrict | 写 0 | 写 0 + hdpatch 防回写 | 写 0 + hdpatch 防回写 | 私有 mount dummy |
| permissive 窗口 | 全局改/短窗 | AVC 节点 flag 授权 setenforce | AVC 节点 flag 授权 setenforce | 清 `selinux_state.enforcing` 短窗（准备提前 + Live 即恢复） |
| lsm 关联 | 无 | 无 | 无 | 无 |

---

## 九、已知风险与注意

1. **每次开机只允许一次完整 UAF 链**：方案四失败后 `safe_park()` 永久驻留（不关 UHID/MCAST fd），重启才能清状态。
2. **不要在驻留状态下重复触发**：B trigger 仍挂在 rss_stat 上，再次触发会再写一次目标。
3. **permissive 窗口**：vivo 看门狗硬复位（Enforcing=0 秒级）；4.10.4 已把窗口压到最短。
4. **SIGPIPE**：writer 管道断开会杀 payload，进而关 fd 释放 fake H/fake A；4.10.4 已 `signal(SIGPIPE, SIG_IGN)`。
5. **强制重启后 f2fs 可能有文件丢 SELinux 标签（变 unlabeled）**，导致 App 读不到自己的配置（如微信读不了 `shared_prefs`）。修复：逐文件 `restorecon`。
6. 只读排查时不要写 `kprobe_events` 以外的 tracefs 状态；用完删探针、`tracing_on=0`。

---

## 十、脚本与环境变量速查

方案四脚本 `cve97935-activate.sh` 相关：

| 环境变量 | 作用 | 默认 |
|---|---|---|
| `ZC_97935_WAITLOAD` | 是否等开机负载（1 才启用 runq 门限） | 0 |
| `ZC_97935_FORCE` | 跳过负载门限 | 0 |
| `ZC_97935_TIMEOUT` | 总超时秒 | 180 |
| `ZC_97935_KSUD` | 指定 ksud 路径 | 从管理器 APK 抽 |
| `CVE97935_STOP_AFTER` | 干跑停在 `leak` / `prep` | 无 |
| `CVE97935_KREAD_SELFTEST` | kread 自测 | 无 |

方案二/三脚本：`ZC_KE_NO_VR=1`（不加载 vrpatch）、`ZC_KE_NO_HD=1`（不加载 hdpatch）、`ZC_SKIP_VR` / `CVE99491_SKIP_VR`（方案三跳过 vr）。

---

## 十一、本目录文件清单

| 文件 | 内容 |
|---|---|
| `0-总说明-反root机制与处置.md` | 本文件：机制、实测、处置、风险、速查 |
| `1-新内核反root验证.md` | 旧内核（gf694bc06e61e）反 root 逐项静态核对 |
| `2-hooks_defend-7个kprobe门.md` | 7 个 kprobe 门的实测与逐项说明 |
| `3-激活流程-含三道门.md` | 激活流程详解（含三道门、kprobe 桶号） |
| `4-方案四-CVE-2026-97935.md` | 方案四完整适配说明（含反 root 章节） |
| `5-反root模块指纹与偏移.txt` | hooks_defend.ko / vr.ko 文件大小、srcversion、vermagic、偏移键 |
| `6-本机profile-反root键.txt` | 本机 profile 中反 root 相关的全部键值 |
| `7-只读扫描方法.md` | kprobe_table 只读枚举方法（可复用脚本思路） |

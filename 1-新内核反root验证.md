# 新内核（gf694bc06e61e）反 root 机制验证

对 `PD2338_A_17.3.6.17.W10.V000L1` 的内核做静态核对，确认它**没有引入新的反 root**，
且旧系统的全部机制照旧。

内核：`/tmp/boot_real.img` 里 0x1000 起的 arm64 Image，19.2 万个 kallsyms 符号。

---

## 一、结论

| 问题 | 结论 |
|---|---|
| 有新增反 root 吗 | **没有**。vivo 定制符号清单与旧内核同构 |
| 旧的反 root 还在吗 | **在**，且地址大多未变 |
| 漏洞被修了吗 | **没有**。两条判据都指向可利用 |
| profile 能用吗 | 格式合法（agent 可完整解析），但需刷机后实测 |

---

## 二、三道门：地址与旧内核完全一致

脚本里这三个常量是硬编码的，换成新内核后**不用改**：

| 门 | 符号 | 地址 | 与旧内核 |
|---|---|---|---|
| ① kprobe pre_handler | `load_module` | `0xffffffc0082dd864` | **相同** |
| ② 符号解析 | （mkmod 处理） | — | — |
| ③ notifier 链 | `module_notify_list` | `0xffffffc00ae54788` | **相同** |

辅助：`kprobe_table` = `0xffffffc00b0868f8`，也**相同**。

---

## 三、反 root / 提权阻断机制逐项核对

全部存在，没有缺失也没有新增：

| 机制 | 符号 | 新内核地址 | 变化 |
|---|---|---|---|
| vivo 模块加载拦截挂载点 | `load_module` | `0xffffffc0082dd864` | 未变 |
| kprobe 哈希表 | `kprobe_table` | `0xffffffc00b0868f8` | 未变 |
| 模块通知链 | `module_notify_list` | `0xffffffc00ae54788` | 未变 |
| 模块签名校验 | `mod_verify_sig` | `0xffffffc0082e7d6c` | — |
| PKCS7 验签 | `verify_pkcs7_signature` | `0xffffffc0084b35a8` | — |
| 模块总开关 | `modules_disabled` | `0xffffffc00b084ce8` | — |
| 内核读文件钩子 | `security_kernel_read_file` | `0xffffffc008963f3c` | — |
| SELinux 全局态 | `selinux_state` | `0xffffffc00b2b3840` | **未变** |
| SELinux 钩子表 | `security_hook_heads` | `0xffffffc00a3808a8` | — |
| SELinux blob 大小 | `selinux_blob_sizes` | `0xffffffc00a380888` | **变了**（旧 `…a3809c8`） |
| setenforce 路径 | `selinux_status_update_setenforce` | `0xffffffc0089858a4` | — |
| AVC 拒绝路径 | `avc_denied` | `0xffffffc00896f580` | — |
| 内核地址隐藏开关 | `kptr_restrict` | `0xffffffc00adadd24` | **未变** |

**唯一变化的是 `selinux_blob_sizes`**，新 profile 已取到新值。

### 没有新增的 vivo 私有反 root

按 `vivo|bbk|vrs|vr_` 扫全部符号，只命中网络/日志/内存统计这类业务模块：

```
kmod_vivo_mem_hook / vivo_net_evolve / vivo_rsc /
vivo_sla_collect / vivo_sla_stats / vivo_tcp / vivologger
```

**没有任何模块加载拦截、root 检测、KSU 检测相关的新符号。**
`ksu_` / `kernelsu_` / `hooks_defend` / `bsp_security` / `is_rooted` / `detect_root`
全部 0 命中。

---

## 四、漏洞是否被修

按 `docs/支持的固件.md` 的两条判据：

### 判据 1：`wacom_remove_shared_data` 里有没有 `synchronize_rcu`

反汇编 `0xffffffc0091eafe0` 起的 400 字节，所有 `bl` 目标：

```
bl @+0x4c  -> kref_put.70033
bl @+0xb4  -> mutex_lock
bl @+0xbc  -> __list_del_entry_valid
bl @+0xe4  -> mutex_unlock
bl @+0xec  -> kfree
bl @+0x15c -> __warn_printk
```

**没有 `synchronize_rcu` → 未修复。**

### 判据 2：`wacom_intuos_irq` 里有没有 `rcu_read_lock`

反汇编 `0xffffffc0091e2188` 起 1600 字节，**没有 rcu 相关调用 → 未修复。**

两条都指向可利用。

---

## 五、profile 字段核对

40 个字段，与旧 profile 一一对齐（新增了 `vr_tracepoint`）。

| 类别 | 字段 | 变化 |
|---|---|---|
| 符号地址 | `uhid_worker` | `…8871f0` → `…8871a8` |
| | `evdev_events` | `…900ad9c` → `…900adc0` |
| | `evdev_events_jt` | `…9854a20` → `…98549d8` |
| | `selinux_blob_sizes` | `…a3809c8` → `…a380888` |
| | `selinux_state` / `kptr_restrict` / `vr_tracepoint` | **未变** |
| site 偏移 | `blob_site_low21` | `0x1692ac` → `0x1692d0` |
| | `avc_site_low21` | `0x16f614` → `0x16f638` |
| | `cred_site_low21` | **未变** `0x1af0b0` |
| 结构体 | `cred_*` / `input_*` / `uhid_*` / `avc_*` | **全部未变** |

**结构体偏移一个都没动** —— 同一内核分支的小版本，只改了符号布局。

### 每个地址都对得上符号

| profile 键 | 在新内核解析为 |
|---|---|
| `uhid_worker` | `uhid_device_add_worker.cfi_jt` ✅ CFI thunk |
| `evdev_events` | `evdev_events` ✅ |
| `selinux_blob_sizes` | `selinux_blob_sizes` ✅ |
| `selinux_state` | `selinux_state` ✅ |
| `kptr_restrict` | `kptr_restrict` ✅ |
| `vr_tracepoint` | `__tracepoint_sys_exit` ✅ |

### `vr_tracepoint` 是手工补的

生成器不输出这个键（可选键）。但它的值就是 `__tracepoint_sys_exit`，
新内核里地址 `0xffffffc00afe1ae8` 与旧内核**完全相同**，所以直接沿用。

`vr_detect_off = 0` 也是正常的：新内核没被 patch 过，不需要 disarm，
agent 会跳过 vr 阶段。

---

## 六、profile 被 agent 接受了吗

把新 profile 喂给 agent 实测：

```
$ CVE99491_PROFILE=./cve-run.profile ./agent --cpu 4
[-] profile is for 5.15.197-gf694bc06e61e-dirty, running 5.15.197-g6f69fe82fbfe-dirty
```

**它读完了整个 profile、校验了 release，只在最后因为 `uname` 不匹配才拒绝。**
说明 40 个字段全部能被 agent 解析（缺失或非法键会报别的错）。

这是保护机制在正常工作，不是 profile 有问题。

---

## 七、仍然没验证的

| 项 | 为什么 |
|---|---|
| 真实刷机后的提权 | 需要设备跑新内核 |
| `selinux_blob_sizes` 新地址的可写性 | 静态推导，未经运行时验证 |
| 三道门在新内核的实际清除效果 | 地址一致只是充分条件，不是证明 |
| Agent 在新内核的 KASLR 泄露 | 需要真机 |

**建议顺序**：刷机后先跑 `lkmcheck`，再 `analyze`，最后才真加载。

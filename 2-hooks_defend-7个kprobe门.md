# hooks_defend.ko 的 7 个 kprobe 门（本机实测）

## 一、怎么确认的

只读枚举内核 `kprobe_table`（64 个桶），读出每个节点的 `kprobe` 结构体：

| 字段 | 偏移 |
|---|---|
| `hlist`（桶链 next） | `0x0` |
| `addr`（被钩函数地址） | `0x28` |
| `pre_handler` | `0x40` |
| `post_handler` | `0x48` |

判定节点属于哪个钩子的依据：
1. 按 `hash_64(addr, 6)` 算出它应在的桶，与实际读到的桶一致（全部 7 个都自洽）；
2. 把 `addr` 减 KASLR slide 后到静态 kallsyms 里查符号名，7 个全部精确落在函数边界（`+0x0`）。

扫描方式：`p:zckr __arm64_sys_getpid wN=@0xADDR`（每次最多 8 个地址），读 `trace` 里 `zckr:` 行的 `wN=`；用完 `-:kprobes/zckr` 删探针、`tracing_on=0`，全程只读。

> 实测时的状态说明：当时设备已由方案三加载（`hdpatch` 在跑），扫描显示 **6 个节点带非零 `pre_handler`**（标 `[HD]`），
> 第 7 个 `load_module`（桶 28）的 `pre_handler` 已经是 **0** —— 它是被方案三清掉的。
> 7 个节点的数量与归属来自「桶号自洽 + addr 精确落在函数边界」，不是只看 handler 非零。

## 二、7 个门

| # | 目标函数 | 静态地址 | 桶 | 作用 |
|---|---|---|---|---|
| 1 | `load_module` | `0xffffffc0082dd8b0` | 28 | 模块加载拦截 |
| 2 | `kallsyms_open` | `0xffffffc0082e84a0` | 4 | /proc/kallsyms 读门（隐藏地址） |
| 3 | `modules_open` | `0xffffffc0082e654c` | 44 | /proc/modules 读门 |
| 4 | `module_sect_read` | `0xffffffc0082e485c` | 5 | module sections 读门 |
| 5 | `kprobe_seq_start` | `0xffffffc00832c8f4` | 32 | kprobe_events 读门 |
| 6 | `proc_dointvec_minmax_sysadmin` | `0xffffffc008170458` | 15 | sysctl 写门（kptr_restrict 等） |
| 7 | `write_enabled_file_bool` | `0xffffffc00832c344` | 23 | module enabled 写门 |

## 三、各门的影响

- **1 `load_module`**：不清 → `finit_module`/`init_module` 被拒，任何别的方案都加载不了模块。方案一~四都会处理。
- **2~5（读门）**：不清 → 用户态读 `/proc/kallsyms`、`/proc/modules`、`/sys/module/*/sections/*`、`kprobe_events` 拿到的是被隐藏/改写的结果。
  - 管理器 `ksud late-load` 需要读 `kallsyms`（方案四已用私有 mount ns 的 live kallsyms 绕过），但**管理器自身界面、其它工具**仍会受影响；
  - 这也是早期"管理器看着没反应/读不到符号"的常见原因。
- **6 `proc_dointvec_minmax_sysadmin`**：不清 → 写 `kptr_restrict` 等 sysctl 失败（方案二/三靠 hdpatch 旁路）。
- **7 `write_enabled_file_bool`**：不清 → 写 module enabled 文件失败（模块的 `enabled` 写门）。

> 4.10.4 起方案四把这 7 个全部清 `pre_handler`（原来只清 `load_module` 一个）。

## 四、清除实现

```
clear_kprobe_gates(H):
  for 每个目标符号（profile 的 symbol.* 键）:
      bucket = (addr * 0x61C8864680B583EB) >> 58
      node = kprobe_table[bucket]
      while node:
          (next, addr, pre) = kread(node + {0, 0x28, 0x40})
          if addr == target and pre != 0:
              write_cred_field(H, node + 0x40, 0)   # 8 字节原子加归零
          node = next
```

日志：`GATE_KP <label> seen=N cleared=M`，汇总 `GATE_KPROBE_DONE cleared=总清数`。

## 五、BTF 结构体

```
kprobe (0x80):
  0x00 hlist
  0x10 list
  0x20 nmissed
  0x28 addr
  0x30 symbol_name
  0x38 offset
  0x40 pre_handler
  0x48 post_handler
  0x50 opcode
  0x58 ainsn
  0x78 flags
```

> 提示：清除的是 `pre_handler`（`+0x40`），不是节点本身。节点仍留在桶里但 handler 为 0 —— 内核 kprobe 调用方会跳过。

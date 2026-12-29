# vivo PD2338 反 root 机制与处置文档

> **重要说明：配套的方案四（CVE-2026-97935 命名直方图触发器 UAF）完整链尚未实机完整验证。**
> 文中方案四部分基于静态核对、只读 kprobe_table 枚举和分阶段干跑（leak/prep/kread）编写，未在干净启动下完成过完整提权链验证；不要据此认为方案四已可直接稳定使用。

# 反 root 文档包（vivo PD2338 / iQOO Neo9，内核 5.15.197-gc6c99cf1cdc5-dirty）

生成时间：2026-12-29
配套版本：zc 4.10.4-zc（versionCode 95）

## 文件

| 文件 | 内容 | 来源 |
|---|---|---|
| `0-总说明-反root机制与处置.md` | **先看这个**：本机反 root 组成、7 个 kprobe 门、vr、notifier、SELinux 窗口、kptr、各方案处置对照、风险 | 汇总 |
| `1-新内核反root验证.md` | 旧内核（gf694bc06e61e）逐项静态核对 | `zc/src/docs/` |
| `2-hooks_defend-7个kprobe门.md` | 7 个 kprobe 门的实测位置、作用、清除实现 | 本次只读枚举 |
| `3-激活流程-含三道门.md` | 激活流程详解（KASLR 泄露、cred 发现、三道门、kprobe 桶号） | `zc/src/docs/` |
| `4-方案四-CVE-2026-97935-完整.md` | 方案四完整适配说明（含反 root 章节、4.10.1~4.10.4 修复记录） | `zc/src/docs/` |
| `5-反root模块指纹与偏移.txt` | hooks_defend.ko / vr.ko 指纹、偏移、结构体 BTF 弧移、桶号公式 | 实测 |
| `6-本机profile-反root键.txt` | 本机 profile 中反 root 相关的全部键值 | 本机 profile |
| `7-只读扫描方法.md` | kprobe_table 只读枚举方法（可复用） | 本次排查 |

## 一句话结论

本机反 root = **hooks_defend 的 7 个 kprobe 门** + **module notifier 链** + **`__tracepoint_sys_exit->funcs`** + **SELinux enforcing** + **vivo 看门狗**（Enforcing=0 秒级硬复位）。
zc 方案四 4.10.4 已把这 7 个门全部清、notifier 清、vr funcs 清、permissive 窗口压到最短、忽略 SIGPIPE、失败驻留前尽力恢复 Enforcing。

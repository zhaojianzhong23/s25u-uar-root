# S25U UAR Root（CVE-2026-143204 · 仅 S25U 6.6.127 · 管理器可选）

三星 Galaxy S25 Ultra（SM-S9380 / 内核 6.6.127）一键提权 APK。
提权引擎来自公开的 S25U UAR 控制台（`libuar.so` + `libkeeper.so`，CVE-2026-143204），
root 后自动用内置 bootstrap 加载所选管理器对应的 6.6 内核模块（CI 现场编译）。

## 支持的内核

仅 6.6.127 的两个 S25U 构建（`libuar.so` 里写死的 profile）：

- `6.6.127-android15-8-pf6bcb69-abogkiS9380ZCUFDZL4-4k`
- `6.6.127-android15-8-p51d15ae-abogkiS9380ZHSFDZL1-4k`

其他内核会直接提示 `EXPLOIT abort: unsupported kernel profile`。

## 可选管理器（App 内下拉选择）

| 选项 | 管理器包名 | 内核模块（6.6 KMI，CI 编译） |
| --- | --- | --- |
| KernelSU 三星 v9 (32687) | `me.weishu.kernelsu` | 内置在三星 ksud 中（uapi 5） |
| BakaSU 35367 | `org.bakasu.bakasu` | BakaSU 35353 + Samsung 兼容补丁 |
| FinaSU 2.2.3 | `me.yuki.fina` | FinaSU 2.2.3 + KDP/DEFEX + SELinux broad-root + kprobe 回退 |
| SukiSU Nova 3.0.1 | `com.sukisu.nova` | SukiSU Nova + Samsung 35204 补丁（cert 947ae944） |
| OneSU 2.1 | `one.su.kernelsu` | OneSU 2.1（源码内置 Samsung KDP/DEFEX/RKP） |

## 使用

1. 先卸载旧的 `CVE-2026-143204` 控制台（同包名 `com.uar.cve2026`，签名不同装不上）。
   如果手机上已装过同名管理器（例如旧版 KernelSU / FinaSU 等），也先卸载，
   否则 `pm install` 会因签名不一致失败。
2. 安装 Release 里的 `S25U-UAR-Root-143204.apk`。
3. 打开 App → 选管理器 → 点「开始攻击」。
4. 成功后 App 会自动执行 bootstrap：`ksud insmod` → `late-load` →
   `dynamic-manager set-apk` → 拉起管理器；随后 App 底部会出现 root 命令行。

## 流程

1. `MainActivity` 把所选管理器的 `ksud`、`kernelsu.ko`、管理器 APK 和 `bootstrap`
   暂存到 `/data/user/0/com.uar.cve2026/`。
2. `runExploit()` 触发 CVE-2026-143204，拿到 root 后 `libuar.so` 的内置 keeper
   在 `/data/local/tmp/uar_console` 提供 root 命令通道（`rootcmd` / `rootout`）。
3. 通过该通道执行 `./bootstrap <flavor> <manager_pkg>`（`patch/bootstrap_s25u.c`），
   由它在 root 下加载内核模块、注册管理器签名并启动管理器。

## 构建

`.github/workflows/build.yml`：

- 4 个 DDK 容器 job 编译 4 份 6.6 的 Samsung 兼容 `kernelsu.ko`
  （BakaSU / FinaSU / SukiSU Nova / OneSU，补丁与 DFRoot v20 相同）；
- APK job 用 NDK 编译 `patch/bootstrap_s25u.c`，Gradle 打包签名，校验内容后发布 Release。

本地没有 Android SDK 时直接推代码触发 Actions 即可。

## 说明

- `prebuilt/libuar.so`、`prebuilt/libkeeper.so` 为公开 UAR 控制台 APK 的原样二进制，
  未做修改；JNI 类名固定为 `com.uar.exploit2.MainActivity`。
- 每次 CI 构建都会生成新的签名 keystore（与旧版本签名不同），升级需卸载重装。
- 仅供自己在已解锁/自有设备上研究使用。

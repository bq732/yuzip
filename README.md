# YuZip · 雨压缩 for fnOS

> 与文件管理器**原生关联**，选择压缩包即可打开。全格式解压/压缩、分卷、多线程、加密；
> 擅长处理「因编码而解不开」的乱码包和被伪装成视频的 ZIP，能按文件头识别真实格式，
> 无后缀裸文件也能解开。支持 x86 与 arm 架构，包内自带运行时，安装无需额外依赖。

![YuZip 图标](src/icons/ICON_256.PNG)

## 界面

桌面端：

![桌面端界面](docs/screenshots/desktop.png)

移动端：

| 解压 | 任务监测 |
|---|---|
| <img src="docs/screenshots/mobile-extract.png" width="280"> | <img src="docs/screenshots/mobile-tasks.png" width="280"> |

## 特性

| 特性 | 说明 |
|---|---|
| **原生文件关联** | 注册桌面入口与 `noDisplay` 打开入口（41 种扩展名），右键「打开方式 → 雨压缩」列出包内内容 |
| **全格式解压** | 7z、ZIP/GZ/BZ2/XZ/ZST、RAR/RAR5、TAR 全家、ISO、CAB、ARJ、LZH、RPM、DEB、CPIO、WIM、MSI、CHM、NSIS、SquashFS、DMG 等 40+ 格式 |
| **智能解压布局** | 单顶层文件夹归档直接用其名字，重复解压落进同一文件夹，不套 `xxx/xxx/`；松散文件或多顶层根才包进包名文件夹；输出目录留空即压缩包所在目录 |
| **分卷** | 读取 `.001`/`.z01`/`.part1.rar`；创建可选 10 MB–4 GB 分卷并报告数量 |
| **覆盖 / 自动重命名** | 解压与压缩共用冲突策略：默认不动原文件，可「覆盖」替换或「自动重命名」整套另存（互斥）；压缩先写临时名、成功再整体替换，取消或失败原包完好 |
| **压缩密码编码** | 加密 ZIP 可选密码编码（UTF-8/GBK/BIG5 等）兼容老工具；自研 WinZip AES-256 写入器按所选编码派生密钥 |
| **非 UTF-8 编码** | 探测还原 7z/RAR/ZIP/TAR 的非 UTF-8 文件名（GBK/BIG5/SHIFT-JIS/CP949/CP437/CP850 等），按原始字节匹配成员、把乱码名改成可读中文 |
| **伪装包** | 「前拼视频、后才是真 ZIP」的包扫描定位真 ZIP 起点再解压，结束清理临时文件 |
| **真实格式检测** | 按文件头识别 7z/ZIP/RAR/TAR/tar.gz 等，无后缀、错后缀文件也能列出与解压 |
| **多线程** | `-mmt` 全流程多线程，可选 1/2/4/8/16 或自动 |
| **后台任务** | 压缩/解压在子线程运行，前端轮询进度与日志，可随时取消并清半成品 |
| **并行任务** | 任务页设同时运行数（1–16，默认 3），超出排队，设置自动保存 |
| **批量解压** | 解压页一次提交多个压缩包；提交前统一校验密码（只弹一次）；分卷包仅允许单选 `.001` 头文件；同批次同名文件自动重命名并在状态提示中说明；超出并行上限的任务自动排队 |
| **四页分离** | 顶部「解压/压缩/任务/密码库」四标签页；任务页同时监测多任务 |
| **树状预览** | 树状目录可展开/折叠，勾选文件夹自动含其下文件并显示大小 |
| **密码库** | 密码可增删改查、弹窗选用；按网关用户（`X-Trim-Userid`）隔离，落盘 `TRIM_PKGVAR/passwords.json`（0600） |
| **按需密码** | 只有真的报密码错才弹框，未加密包不弹 |
| **卸载可选** | 卸载时选「保留配置和数据」（密码库、并行任务数）或「删除所有配置和数据」 |
| **安全** | 只接受 `/volN/...`，双侧 realpath 校验，成员路径逐段过滤，按 uid 走 `trim.file.checkUserACL`，失败即拒 |

各版本的详细改动见 [CHANGELOG.md](CHANGELOG.md)；`manifest` 的 `change_log`（应用中心的更新信息）只写最近一个版本的更新内容，历史版本不再罗列。

## 安装

- `com.yu.yuzip-<版本>-x86.fpk` — Intel / AMD NAS
- `com.yu.yuzip-<版本>-arm.fpk` — ARM64 NAS

在 fnOS 应用中心安装。
不依赖系统 Python，也无需在应用中心确认额外依赖。两个架构的二进制不能混用，请务必下载与设备匹配的架构包。

> 发布包已用飞牛开发者证书签名（`build.sh` 检测到证书会自动签名）。若本机未导入证书，
> 会回退到 `--nosign` 生成调试包；可用 `YUZIP_NOSIGN=1` 强制生成未签名包。

## 构建

需要：`bash`、`curl`、`tar`+`xz`、`python3`（用于裁剪内置 Python 运行时），以及飞牛的 [`fnpack`](https://developer.fnnas.com/docs/cli/fnpack) 打包工具。

```bash
git clone https://github.com/wsy741963/yuzip && cd yuzip

export FNPACK=/path/to/fnpack        # 或把 fnpack 放进 PATH
export YUZIP_PY=/path/to/python3     # 用于裁剪内置 Python 运行时

./build.sh --deps-only   # 只下载/裁剪依赖：7-Zip、Web SDK、内置 Python（缓存到 workdir/deps）
./build.sh               # 生成 stage-x86 / stage-arm 并打包到 dist/
./build.sh --clean       # 先清 dist/ 再打
```

`build.sh` 会：下载两个架构的 7-Zip 静态二进制、fnOS Web SDK 与 Python 运行时（由
`tools/trim_python.py` 裁剪）→ 按 `src/` 生成 `stage-<arch>/`（替换 `manifest` 的 `platform`、
内置对应架构 Python）→ 拷贝图标 → `fnpack build`（有证书则签名，否则 `--nosign`）。
`stage-*`、`dist/`、`workdir/deps/` 为生成物，不进版本库。

### 签名

一次性导入飞牛签发的开发者证书（私钥 + 证书）：

```bash
fnpack cert import -key <开发者私钥路径> -crt <开发者证书路径>
fnpack cert status                  # 确认 Key/Cert 都在
```

之后直接 `./build.sh` 即可：检测到已配置证书就签名，没配才回退到 `--nosign`（调试包）。
想强制出未签名包用 `YUZIP_NOSIGN=1 ./build.sh`。

## 测试

`tools/tests-regress.py` 功能回归（各格式压缩/解压、分卷、分卷 ZIP 直读与零临时文件、
AES 内存解密、密码、GBK 与非 UTF-8 文件名还原、伪装 ZIP、真实格式检测、文件夹排序与大小、
按成员解压、路径穿越与越界拒绝、密码库与按需弹框、SFX ZIP、分卷清理、覆盖与自动重命名、
智能解压布局（顶层文件夹复用/合并、松散内容归包名文件夹、整套另存）、
日志轮转与临时文件清理、解压体积上限与磁盘空间守卫）。
它不依赖 fnOS，任何平台的 7-Zip CLI 都能跑（macOS 本机需设 `YUZIP_DEV_NO_ACL=1` 绕过网关 ACL）：

```bash
YUZIP_DEV_NO_ACL=1 YUZIP_7Z=/path/to/7zz python3 tools/tests-regress.py
# 可用 YUZIP_TMP 换测试目录；期望输出：214 pass, 0 fail（既无 libzstd 也无 zstd 命令时跳过 3 项）
```

解压体积上限默认 64 GiB，超限会弹窗询问是否继续；用户确认后仅绕过体积上限，压缩比异常与不安全路径仍会拦截。
可用 `YUZIP_EXTRACT_MAX_BYTES` 覆盖阈值。解压前还会检查目标盘剩余空间，空间不足即中止并提示，
预留量可用 `YUZIP_EXTRACT_FREE_MARGIN`（默认 512 MiB）调整。

压缩/解压的长任务没有总时长上限：7-Zip 的停滞超时按「连续多久没有任何输出」判定，
默认 3600 秒，可用 `YUZIP_RUN_TIMEOUT` 调整。只要 7-Zip 还在吐进度就持续续期，
所以几十小时的分卷压缩不会被误杀；真正卡死（损坏归档、无响应挂载）才会中止。

## 项目结构

```
src/                 唯一源码
  server.py          后端入口：加载 yuzip_server/ 分片，Unix Socket HTTP 服务
  yuzip_server/      后端职责分片（ACL/密码库/编解码/队列/解压/压缩/HTTP 等），由入口按序合并
  app.js             前端运行时（由 app_modules/ 拼接生成，勿直接编辑）
  app_modules/       前端源码分片（按功能拆分，改动后运行 tools/build_appjs.py 重新生成 app.js）
  index.html style.css         前端页面与样式
  cmd-main           生命周期脚本模板（start/stop/status）
  manifest ui-config.json privilege.json resource.json
  i18n/              应用描述与多语言变更日志（desc/change_log，须与 manifest 同步）
  icons/             自备静态图标（ICON.PNG 64px、ICON_256.PNG 256px），替换后重新构建即生效
template/cmd/        fnpack 项目骨架的各生命周期脚本（含卸载保留/删除数据）
template/wizard/     卸载向导（选择保留/删除配置与数据）
build.sh             下载依赖 → 裁剪 Python → 生成 stage → 打包
tools/               测试脚本（功能回归、契约、分卷、卸载、拆包完整性）与裁剪/生成工具
docs/screenshots/    README 界面截图（不参与打包）
```

生成的 `stage-<arch>/` 就是 fnpack 认识的项目目录：

```
manifest              INI，x86/arm 各一份
cmd/main              启停脚本（0 运行中 / 3 未运行）
config/privilege      run-as: package，用户名 com.yu.yuzip
config/resource       api-scope: trim.file.userAccess, trim.file.userAcl
app/ui/config         网关入口 /app/com-yu-yuzip + 文件关联 + 控制项权限
app/server.py         HTTP 后端入口（纯标准库，运行时加载 app/yuzip_server/ 分片）
app/yuzip_server/      HTTP 后端职责分片（随 server.py 一并安装）
app/www/              前端页面（app.js 已由源码分片生成）与 vendor/trimjs.js
app/bin/7zzs          静态 7-Zip 26.06
app/runtime/          内置 Python 3.12（对应架构）
wizard/uninstall      卸载数据处理选择
```

## 已知限制

- **部分格式只能解压不能创建**：RAR、RAR5、ARJ、LZH、ISO、CAB、WIM、RPM、DEB、MSI、CHM 等是
  7-Zip 只读格式（无开源编码器）；界面标注「仅解压」，选错会明确报错，不会静默降级。
  ZST / tar.zst 例外：7-Zip 本身不支持创建，压缩优先通过 ctypes 调用系统 libzstd 完成；
  仅当系统既无 libzstd 动态库也无 `zstd` 命令时才明确提示并跳过。
- **压缩端编码仅 ZIP 实际生效**：7z / RAR 等由 7-Zip 自身逻辑处理（Linux 版 `7zz` 不支持 `-mcp`）；
  ZIP 加密（不论密码编码）一律走自研 WinZip AES-256 写入器，故**加密 ZIP 不支持分卷**，
  超过 4 GB / 65535 项或密码含所选编码无法表示的字符时会明确报错；
  非加密 ZIP 的文件名编码不受此限。
- 加密 RAR5、极老 ARJ 依赖 7-Zip 自身兼容性；分卷包需要所有分卷在同一目录。
- 取消任务会删除写了一半的压缩包（含已生成分卷），**已解压出的文件不回滚**。

## 致谢

- [7-Zip](https://www.7-zip.org/)（Igor Pavlov）— 压缩引擎，包内 `app/bin/7z-License.txt` 为其许可证全文。
- [@trimjs/web-app](https://www.npmjs.com/package/@trimjs/web-app) — fnOS Web SDK。
- [python-build-standalone](https://github.com/astral-sh/python-build-standalone) — 内置 Python 运行时。
- [IP7z/7zip](https://github.com/ip7z/7zip) 与 [busybox](https://busybox.net/) 提供可复现的静态二进制来源。

## 许可证

本项目源码（`src/`、`build.sh`、`tools/`、`tools/tests-regress.py` 等测试脚本）以 MIT 发布，见 [LICENSE](LICENSE)。
包内捆绑的 7-Zip 二进制遵循其自身许可证（LGPL + unRAR restriction），不适用 MIT。

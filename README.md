# YuZip · 雨压缩 for fnOS

> 文件管理器原生关联打开。全格式解压/压缩（42 种）、分卷、多线程、加密、批量解压；可设置覆盖或自动重命名，智能解压到独立文件夹不散一地；擅长乱码包与伪装 ZIP，按文件头识别真实格式。自带运行时，支持 x86/arm。

雨压缩是飞牛 fnOS 上的压缩与解压工具。可以从文件管理器直接打开压缩包，预览目录、只解出选中的文件，或一次提交多个解压任务。支持分卷、加密、文件名编码修复和多层嵌套解压。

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
| **原生文件关联** | 桌面入口与 `noDisplay` 打开入口（41 种扩展名），右键打开列出包内内容 |
| **全格式解压** | 7z、ZIP/GZ/BZ2/XZ/ZST、RAR/RAR5、TAR、ISO、CAB、ARJ、LZH、RPM、DEB、CPIO、WIM、MSI、CHM、NSIS、SquashFS、DMG 等 42 种 |
| **智能解压布局** | 单顶层文件夹直接用其名，重复解压落同一文件夹不套 `xxx/xxx/`；松散或多顶层根才套包名，文件不散一地；输出留空即压缩包所在目录 |
| **分卷** | 读 `.001`/`.z01`/`.part1.rar`；创建 10 MB–4 GB 分卷 |
| **覆盖 / 自动重命名** | 解压、批量解压、压缩同一组选项，互斥；默认自动重命名（整套另存为 `_1`），也可改为覆盖；压缩先写临时名成功再替换，取消/失败原包完好 |
| **压缩密码编码** | 加密 ZIP 可选 UTF-8/GBK/BIG5 等编码兼容老工具；自研 WinZip AES-256 按所选编码派生密钥 |
| **非 UTF-8 编码** | 还原 7z/RAR/ZIP/TAR 非 UTF-8 文件名（GBK/BIG5/SHIFT-JIS/CP949/CP437/CP850 等），按原始字节匹配成员 |
| **伪装包** | 扫描定位「前视频后 ZIP」的真 ZIP 起点再解压，结束清理临时文件 |
| **真实格式检测** | 按文件头识别 7z/ZIP/RAR/TAR/tar.gz，无后缀/错后缀也能列出解压 |
| **多线程** | `-mmt` 全流程多线程，可选 1/2/4/8/16 或自动 |
| **后台任务** | 子线程运行，前端轮询进度日志，可取消并清半成品 |
| **并行任务** | 同时运行数 1–16（默认 3），超出排队，设置自动保存 |
| **批量解压** | 一次提交多个包；统一验密只弹一次；分卷仅选 `.001`；同批次同名文件按所选覆盖/自动重命名处理；超出上限排队 |
| **四页分离** | 顶部「解压/压缩/任务/设置」四标签页（密码库在设置页顶部）；任务页同时监测多任务 |
| **树状预览** | 目录展开/折叠，勾选文件夹含其下文件并显示大小 |
| **可选增强** | 自动尝试密码库、从文件管理器打开后自动解压、嵌套包递归解压与清理、识别内层隐写包、成功后删原包（设置页开关，默认关闭） |
| **密码库** | 增删改查、弹窗选用；按 `X-Trim-Userid` 隔离，落盘 `TRIM_PKGVAR/passwords.json`（0600） |
| **按需密码** | 只有真的报密码错才弹框，未加密包不弹 |
| **卸载可选** | 保留或删除配置与数据（密码库、并行数） |
| **安全** | 只接受 `/volN/...`，双侧 realpath 校验、成员路径逐段过滤、按 uid 走 `trim.file.checkUserACL` |

历史改动见 [CHANGELOG.md](CHANGELOG.md)；manifest 的 `change_log` 只写最新版本。

## 安装

在 fnOS 应用中心手动安装与处理器匹配的 FPK。安装包内置 Python 3.12 与 7-Zip，无需额外依赖；两个架构二进制不能混用，须匹配设备。

> `build.sh` 检测到证书自动签名，否则回退 `--nosign`；`YUZIP_NOSIGN=1` 强制未签名。

## 构建

需要 `bash`、`curl`、`tar`+`xz`、`python3` 与飞牛 [`fnpack`](https://developer.fnnas.com/docs/cli/fnpack)。

```bash
# 默认同时构建 x86 和 ARM64
./build.sh

# 只构建 x86 的未签名调试包
YUZIP_ARCHS=x86 YUZIP_NOSIGN=1 ./build.sh
```

脚本按架构下载并缓存 7-Zip、fnOS Web SDK 和 Python 运行时，在 `stage-<arch>/` 生成打包目录，最终将 FPK 写入 `dist/`。

| 参数或变量 | 用途 |
|---|---|
| `./build.sh --deps-only` | 只准备依赖，缓存到 `workdir/deps/`。 |
| `./build.sh --clean` | 先移除 `dist/` 中旧的雨压缩 FPK，再构建。 |
| `YUZIP_ARCHS` | 用空格分隔要构建的架构，默认 `"x86 arm"`。 |
| `YUZIP_7Z_VER` | 指定 7-Zip 版本，默认 `26.06`。 |
| `YUZIP_NOSIGN=1` | 即使已配置开发者证书，也生成未签名包。 |

### 签名与 Windows 调试包

若已配置飞牛开发者证书，构建脚本默认签名。未配置证书时使用 `--nosign`。以下示例使用默认的 fnpack 路径。

```bash
./workdir/fnpack cert import -key /path/to/private.key -crt /path/to/certificate.crt
./workdir/fnpack cert status
```

如果 Windows 版 fnpack 打出的**未签名调试包**缺少执行权限，可运行以下脚本。它会原地修复启动脚本和内置程序的权限，并更新校验值。请按实际文件名替换示例路径。

```powershell
python tools/fix_fpk_modes.py dist/com.yu.yuzip-1.1.5-x86.fpk
```

## 测试

可在 Linux 或 macOS 上运行，无需安装 fnOS。准备 Python 3、Node.js、Bash 和可执行的 7-Zip CLI。若修改了 `src/app_modules/`，先运行 `python3 tools/build_appjs.py` 重新生成 `src/app.js`。

```bash
node --check src/app.js
node --test tools/test_auto_start.cjs
python3 tools/test_split_integrity.py
python3 tools/tests-uninstall.py
```

后端回归脚本会清空自己的测试目录。下面使用独立的临时目录，并将跳过飞牛网关权限检查的选项限制在测试子 Shell 中。请把 `YUZIP_7Z` 改为本机的 `7zz` 或 `7zzs` 路径。

```bash
(
  set -eu
  export YUZIP_7Z=/path/to/7zzs
  export YUZIP_DEV_NO_ACL=1
  YUZIP_TMP=$(mktemp -d /tmp/yuzip-regress.XXXXXXXX)
  YUZIP_FEATURE_TMP=$(mktemp -d /tmp/yuzip-features.XXXXXXXX)
  export YUZIP_TMP YUZIP_FEATURE_TMP

  python3 tools/tests-regress.py
  python3 tools/tests-features.py
  python3 tools/test_resolve_confirm.py
  python3 tools/test_split_merge.py
  python3 tools/test_split_bigfile.py
)
```

主回归套件覆盖 218 项，缺少 zstd 支持时会跳过相关用例。另有 38 项功能测试、5 项前端测试和 7 项卸载测试，覆盖自解压包验密、按账号保存设置、选择性解压、多层隐写包清理及卸载后保留或删除数据。完整检查流程见 [CI 配置](.github/workflows/ci.yml)。

## 项目结构

```
src/                 应用源码
  server.py          后端入口：加载 yuzip_server/ 分片，Unix Socket HTTP 服务
  yuzip_server/      后端模块，由 server.py 按顺序加载
    settings.py      用户设置、密码候选和加密成员验证
    nested.py        递归解压、隐写包识别和清理
  app.js             前端运行时（由 app_modules/ 拼接生成，勿直接编辑）
  app_modules/       前端源码分片（按功能拆分，改动后运行 tools/build_appjs.py 重新生成 app.js）
  index.html         页面结构
  style.css          主题和响应式布局
  cmd-main           生命周期脚本模板（start/stop/status）
  manifest ui-config.json privilege.json resource.json
  i18n/              应用描述与多语言变更日志（须与 manifest 同步）
  icons/             ICON.PNG 64px、ICON_256.PNG 256px
template/cmd/        fnpack 骨架生命周期脚本（含卸载数据处理）
template/wizard/     卸载向导（保留/删除配置与数据）
build.sh             下载依赖 → 裁剪 Python → 生成 stage → 打包
tools/               测试与裁剪/生成工具
docs/screenshots/    README 截图（不打包）
```

`stage-<arch>/` 即 fnpack 项目目录：

```
manifest              INI，x86/arm 各一份
cmd/main              启停脚本（0 运行中 / 3 未运行）
config/privilege      run-as: package，用户 com.yu.yuzip
config/resource       api-scope: trim.file.userAccess, trim.file.userAcl
app/ui/config         网关入口 /app/com-yu-yuzip + 文件关联 + 权限
app/server.py         HTTP 后端入口（纯标准库，运行时加载分片）
app/yuzip_server/     后端职责分片（随 server.py 一并安装）
app/www/              前端页面（app.js 由源码分片生成）与 vendor/trimjs.js
app/bin/7zzs          静态 7-Zip 26.06
app/runtime/          内置 Python 3.12（对应架构）
wizard/uninstall      卸载数据处理选择
```

## 已知限制

- **部分格式只能解压**：RAR、RAR5、ARJ、LZH、ISO、CAB、WIM、RPM、DEB、MSI、CHM 是 7-Zip 只读格式；界面标「仅解压」，选错明确报错。ZST/tar.zst 例外：压缩优先 ctypes 调系统 libzstd，无 libzstd 且无 `zstd` 命令才提示跳过。
- **压缩编码仅 ZIP 生效**：7z/RAR 由 7-Zip 处理（Linux `7zz` 不支持 `-mcp`）；ZIP 加密一律走自研 WinZip AES-256，故**加密 ZIP 不支持分卷**，超 4 GB / 65535 项或密码含编码外字符会报错；非加密 ZIP 文件名编码不受限。
- 加密 RAR5、极老 ARJ 依赖 7-Zip 自身兼容性；分卷包需要所有分卷在同一目录。
- 取消任务会删除写了一半的压缩包（含已生成分卷），**已解压出的文件不回滚**。

## 致谢

- [7-Zip](https://www.7-zip.org/)（Igor Pavlov）— 压缩引擎，许可证见 `app/bin/7z-License.txt`。
- [@trimjs/web-app](https://www.npmjs.com/package/@trimjs/web-app) — fnOS Web SDK。
- [python-build-standalone](https://github.com/astral-sh/python-build-standalone) — 内置 Python 运行时。
- [IP7z/7zip](https://github.com/ip7z/7zip) 与 [busybox](https://busybox.net/) 提供可复现的静态二进制来源。

## 许可证

源码以 MIT 发布，见 [LICENSE](LICENSE)。包内 7-Zip 二进制遵循自身许可证（LGPL + unRAR restriction），不适用 MIT。

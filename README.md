# YuZip · 雨压缩 for fnOS

> 文件管理器原生关联打开。全格式解压/压缩（42 种）、分卷、多线程、加密、批量解压；可设置覆盖或自动重命名，智能解压到独立文件夹不散一地；擅长乱码包与伪装 ZIP，按文件头识别真实格式。自带运行时，支持 x86/arm。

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
| **四页分离** | 顶部「解压/压缩/任务/密码库」四标签页；任务页同时监测多任务 |
| **树状预览** | 目录展开/折叠，勾选文件夹含其下文件并显示大小 |
| **密码库** | 增删改查、弹窗选用；按 `X-Trim-Userid` 隔离，落盘 `TRIM_PKGVAR/passwords.json`（0600） |
| **按需密码** | 只有真的报密码错才弹框，未加密包不弹 |
| **卸载可选** | 保留或删除配置与数据（密码库、并行数） |
| **安全** | 只接受 `/volN/...`，双侧 realpath 校验、成员路径逐段过滤、按 uid 走 `trim.file.checkUserACL` |

历史改动见 [CHANGELOG.md](CHANGELOG.md)；manifest 的 `change_log` 只写最新版本。

## 安装

- `com.yu.yuzip-<版本>-x86.fpk` — Intel / AMD NAS
- `com.yu.yuzip-<版本>-arm.fpk` — ARM64 NAS

在 fnOS 应用中心安装。自带运行时，无需额外依赖；两个架构二进制不能混用，须匹配设备。

> `build.sh` 检测到证书自动签名，否则回退 `--nosign`；`YUZIP_NOSIGN=1` 强制未签名。

## 构建

需要 `bash`、`curl`、`tar`+`xz`、`python3` 与飞牛 [`fnpack`](https://developer.fnnas.com/docs/cli/fnpack)。

```bash
git clone https://github.com/wsy741963/yuzip && cd yuzip

export FNPACK=/path/to/fnpack        # 或在 PATH 中
export YUZIP_PY=/path/to/python3     # 裁剪内置 Python 用

./build.sh --deps-only   # 只下载/裁剪依赖到 workdir/deps
./build.sh               # 生成 stage 并打包到 dist/
./build.sh --clean       # 先清 dist/
```

`build.sh`：下载两架构 7-Zip、Web SDK、Python（由 `tools/trim_python.py` 裁剪）→ 按 `src/` 生成 `stage-<arch>/`（替换 manifest `platform`）→ 拷图标 → `fnpack build`。`stage-*`、`dist/`、`workdir/deps/` 不入库。

### 签名

导入开发者证书（私钥 + 证书）：

```bash
fnpack cert import -key <开发者私钥路径> -crt <开发者证书路径>
fnpack cert status                  # 确认 Key/Cert
```

之后 `./build.sh` 自动签名；`YUZIP_NOSIGN=1 ./build.sh` 强制未签名。

## 测试

`tools/tests-regress.py` 覆盖各格式压缩/解压、分卷、AES、密码、非 UTF-8 还原、伪装 ZIP、真实格式检测、路径穿越拒绝、密码库、SFX、覆盖/重命名、智能布局、体积与空间守卫等。不依赖 fnOS，任意平台 7-Zip CLI 可跑（macOS 设 `YUZIP_DEV_NO_ACL=1`）：

```bash
YUZIP_DEV_NO_ACL=1 YUZIP_7Z=/path/to/7zz python3 tools/tests-regress.py
# YUZIP_TMP 换测试目录；期望 219 pass, 0 fail（无 rar 命令跳 1 项，无 libzstd 且无 zstd 命令时再跳 3 项）
```

体积上限默认 64 GiB，超限弹窗询问；确认仅绕过上限，压缩比异常与不安全路径仍拦截。阈值 `YUZIP_EXTRACT_MAX_BYTES` 可调；解压前查剩余空间，不足即中止，预留量 `YUZIP_EXTRACT_FREE_MARGIN`（默认 512 MiB）。

长任务无总时长上限：停滞超时按连续无输出判定，默认 3600 秒（`YUZIP_RUN_TIMEOUT`）；有进度即续期，真卡死才中止。

## 项目结构

```
src/                 唯一源码
  server.py          后端入口：加载分片 + Unix Socket HTTP
  yuzip_server/      后端职责分片，入口按序合并
  app.js             前端运行时（app_modules/ 拼接生成，勿直接编辑）
  app_modules/       前端源码分片（改后运行 tools/build_appjs.py）
  index.html style.css         页面与样式
  cmd-main           生命周期脚本模板（start/stop/status/restart）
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
app/yuzip_server/      后端职责分片
app/www/              前端页面与 vendor/trimjs.js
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

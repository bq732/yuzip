# YuZip · 雨压缩 for fnOS

<img src="src/icons/ICON_256.PNG" alt="雨压缩图标" width="88" align="right">

雨压缩是飞牛 fnOS 上的压缩与解压工具。可以从文件管理器直接打开压缩包，预览目录、只解出选中的文件，或一次提交多个解压任务。支持分卷、加密、文件名编码修复和多层嵌套解压。

[安装](#安装) · [解压](#解压) · [压缩](#压缩) · [密码库与自动解压](#密码库与自动解压) · [清理与嵌套](#清理与嵌套) · [构建](#构建) · [测试](#测试)

## 安装

在 fnOS 应用中心手动安装与处理器匹配的 FPK。当前版本为 `1.1.5`。安装包内置 Python 3.12 和 7-Zip，无需单独安装 Python。

| 设备 | 安装包 |
|---|---|
| Intel / AMD 64 位 NAS | `com.yu.yuzip-<版本>-x86.fpk` |
| ARM64 NAS | `com.yu.yuzip-<版本>-arm.fpk` |

在 fnOS 中为雨压缩授权需要访问的目录。当前账号需要有源文件的读取权限和输出目录的写入权限。修改授权目录后，后端会读取新的授权范围，无需重启。

应用有「解压」「压缩」「任务」「设置」四个入口，手机端在底栏单排显示。**密码库位于「设置」页顶部。** 版本记录见 [CHANGELOG.md](CHANGELOG.md)。

## 解压

1. 在飞牛文件管理器中选择「打开方式 → 用雨压缩打开」，或在「解压」页点「浏览…」选择文件，再点「打开」。选中的包以文件名显示在输入框下方，输入框只显示手动输入的路径。
2. 在「包内文件」中查看目录。**不勾选时解压全部内容**。勾选文件夹会选中其子项，也可以取消其中的个别文件。
3. 确认输出目录和同名文件处理方式，点「开始解压」。在「任务」页查看进度、日志和结果。

下图以 7z 自解压包 `旅行资料.exe` 为例。只勾选 `原始照片.7z`，就不会解出旁边的相册和文本。若开启了递归解压，雨压缩还会继续解开选中的 7z 包，并保留外层 EXE。

![桌面端预览自解压包并选择其中一个内层包](docs/screenshots/selective-extract.png)

### 格式识别与文件关联

- 飞牛文件管理器注册了包括 `.exe` 在内的 **42 种扩展名**，完整列表见 [文件关联配置](src/ui-config.json)。图片、音频和视频没有注册为打开方式，可从应用内选择。
- 优先按文件内容识别格式，支持 ZIP、7z、RAR/RAR5、TAR 及其常见压缩格式、ISO、CAB、WIM 等。对于错后缀、无后缀或带有前缀的归档，无需先改名。
- 打开 EXE 自解压包时直接读取其中的归档，**不会运行 EXE**。对于带前缀的 7z，程序在文件前 16 MiB 内查找起始头并校验 CRC。普通程序不会仅凭 `.exe` 后缀开始解压。
- 文件名乱码时，可切换「文件名编码」后重新打开。支持自动识别，以及 GBK、GB18030、Big5、Shift-JIS、CP949、CP437、CP850 等编码。

### 输出目录、批量与分卷

| 场景 | 处理方式 |
|---|---|
| 输出目录留空 | 解压到压缩包所在目录。包内只有一个顶层文件夹时沿用该名称，有多个顶层目录或散文件时创建包名文件夹。 |
| 目标文件已存在 | 默认「自动重命名」，将整套目录另存为 `文件夹_1` 等名称。也可选「覆盖已有文件」，两项互斥。 |
| 一次解压多个包 | 多选后点「批量解压」。提交前统一预检密码，按包创建任务。同名输出按所选的覆盖或自动重命名方式处理，超出并行数的任务排队。分卷包请单独打开。 |
| 分卷压缩包 | 把全部分卷放在同一目录，单独打开入口文件。数字分卷选 `.001`，分卷 ZIP 选 `.zip` 并保留同目录中的 `.z01` 等分卷，分卷 RAR 选 `.part1.rar`。 |

## 压缩

在「压缩」页添加文件或目录，选择格式、压缩级别、线程数和输出路径。支持创建 `7z`、`zip`、`tar`、`tar.gz`、`tar.bz2`、`tar.xz`、`tar.zst`、`gz`、`bz2` 和 `xz`。RAR、ISO、CAB 等格式仅支持解压。

- **加密**支持 7z 和 ZIP。7z 设置密码后会同时加密文件名，ZIP 使用 WinZip AES-256，可指定密码编码。加密 ZIP 不支持分卷。加密 ZIP 和使用旧式文件名编码创建的 ZIP 不支持 ZIP64，超过 4 GB 或 65535 项时建议改用 7z。
- **分卷**可选 10 MB 至 4 GB 的预设，也可自定义大小。是否可用取决于格式和加密选项。
- **线程数**可选自动或 1、2、4、8、16。
- **同名处理**默认自动重命名，也可改为覆盖。压缩先写入临时文件，全部成功后再替换目标文件。
- **tar.zst** 优先使用系统 `libzstd`，缺少该库时尝试调用 `zstd` 命令。

## 密码库与自动解压

在「设置 → 密码库」中输入密码和可选备注，点击「保存」。可查看、修改或删除已保存的密码，也可以在密码弹窗中选用已有条目或勾选「同时加入密码库」。

「自动解压与密码」「清理与嵌套」的主功能开关默认关闭；下级行为选项「缓存已匹配密码」「成功后清理中间压缩包」默认开启，但只在上层「自动尝试密码」「自动递归解压内层压缩包」开启后生效。设置按账号自动保存，对后续新任务生效。

| 选项 | 开启后的行为 |
|---|---|
| 自动尝试密码 | 优先尝试当前密码，再从当前账号的密码库匹配。没有匹配项时弹窗请求输入。内层包先复用外层实际生效的密码，并始终再试一次任务当前密码（关闭本开关也试一次）；手动输入内层密码成功后，同一任务后续的内层包会优先复用它。 |
| 从文件管理器打开后自动开始解压 | 仅在从文件管理器打开、确认格式并成功列出内容后自动开始一次。仅凭扩展名尝试打开时只显示预览，需要手动点「开始解压」。 |

当前密码按弹窗中选择的编码尝试（默认 UTF-8），密码库条目统一按 UTF-8 尝试，候选按真实字节去重，最多尝试 240 个候选项。旧压缩包使用其他密码编码时，可在密码弹窗中手动选择。部分加密 7z 可以直接列出文件名，雨压缩会测试首个有数据的加密成员来验证密码。密码库条目多或加密成员较大时，验证可能需要更长时间。

自动匹配成功的来源会按实际情况标注：仍在密码库中显示「密码库」，不在密码库但由缓存命中时显示「缓存」。「缓存已匹配密码」默认开启，但仅在「自动尝试密码」开启时生效（关闭「自动尝试密码」时设置页会隐藏缓存选项），此时自动匹配或手动验证成功（列表预览、解压、内层弹窗）的密码会在内存中按压缩包缓存到设定有效期（默认 1 小时），下一次打开或解压同一文件时优先尝试；关闭「缓存已匹配密码」或「自动尝试密码」时立即失效（密码库条目增删改不影响缓存）。

<details>
<summary>查看手机设置界面示例（图中已开启部分选项）</summary>

<img src="docs/screenshots/mobile-settings.png" width="360" alt="手机设置页，密码库位于顶部，保留隐写载体位于识别并解压内层隐写包下方">

</details>

## 清理与嵌套

在「设置 → 清理与嵌套」中开启「自动递归解压内层压缩包」。雨压缩只检查本次解出的文件，跳过 DOCX、XLSX、PPTX、APK、JAR 等常见容器。若只勾选了部分成员，只有实际解出的内层包才参与递归。关闭该开关时，其下方的选项会隐藏。内层包默认继承外层的覆盖/自动重命名、密码、文件名编码与线程设置，并按内层格式只使用有效参数。

| 选项 | 默认值 | 说明 |
|---|---|---|
| 成功后清理中间压缩包 | 开 | 默认开启，仅开启「自动递归解压内层压缩包」后生效。仅当某个内层包及其更深层都成功解出后，才删除该中间包和同组新解出的分卷。 |
| 最大嵌套层数 | 3 层 | 可设 1–8 层。最外层原包直接包含的所有压缩包都算第 1 层。 |
| 最多处理的内层压缩包数 | 200 个 | 可设 1–10000 个。每个任务各层合计，普通文件和最外层原包不计入。失败或跳过密码算一次，同一包重试密码只算一次。 |
| 识别并解压内层隐写包 | 关 | 额外按内容检查图片、音视频和无后缀等文件。大量媒体文件会增加扫描时间。 |
| 保留隐写载体 | 关 | 开启「识别并解压内层隐写包」后显示。勾选「成功后清理中间压缩包」后可调。 |
| 全部成功后删除原始压缩包 | 关 | 独立控制最外层原包。仅在完整解压成功后删除。按成员解压、取消任务或原文件已被替换时均保留。 |

### 隐写载体什么时候会被删除？

例如，`资料.zip` 中的 `视频.mp4` 末尾拼接了 ZIP，里面又有一张带 7z 归档的 `图片.png`。开启隐写包识别后，雨压缩会逐层处理这两个归档，沿用上述层数、数量和密码规则。这里识别的是可直接读取的归档结构，不解析像素或音频采样中的隐藏信息。

**开启中间包清理后，成功解开的隐写载体默认也会被删除。** 若需保留原图片或视频，请同时勾选「保留隐写载体」。

| 成功后清理中间压缩包 | 保留隐写载体 | 普通中间包 | 隐写载体 |
|---|---|---|---|
| 关 | 不生效 | 保留 | 保留 |
| 开 | 关 | 删除 | 删除 |
| 开 | 开 | 删除 | 保留 |

上表仅适用于该包及其所有内层都已成功解出的情况。如果内层包需要密码，可以重试或取消输入以跳过该包。遇到失败、跳过、超限或部分损坏时，会保留受影响的包、它的上层包和最外层原包。取消任务不会恢复已经清理的文件。

## 任务与数据

- 「任务」页可设置并行任务数，默认 3 个，范围 1–16。等待内层密码的任务仍占一个并行名额。
- 关闭应用窗口后，任务继续在后台运行。服务仍在运行时，重新打开页面会恢复进度监测和待处理的内层密码提示。停止整个应用服务会中断运行中的任务。
- 密码库和解压设置按飞牛网关账号隔离。设置保存在 `TRIM_PKGVAR/settings-<uid>.json`。升级时若只有旧版 `settings.json`，各账号沿用其中的初始设置，但「全部成功后删除原始压缩包」需要本人重新开启。
- 密码库文件为 `passwords.json`，密钥为 `passwords.json.key`。自动匹配或手动验证成功的密码默认缓存在内存中（按账号和文件，最多 128 条），仅在「自动尝试密码」开启时跨任务生效；跨任务缓存有效期默认 1 小时，可在设置中调整（1–1440 分钟）。关闭「缓存已匹配密码」后，缓存只在当前任务内生效。
- 卸载时选择「保留配置和数据」，重装后可继续使用各账号设置、密码库及密钥、并行任务数。选择「删除所有配置和数据」会清空应用数据目录。卸载不会删除用户目录中的压缩包或解压结果。

### 资源限制

程序只接受 `/volN/...` 下的授权路径，按当前账号检查文件访问权限，解压前检查成员路径和目标磁盘剩余空间。下面的环境变量可调整服务端限制。

| 环境变量 | 默认值 | 用途 |
|---|---|---|
| `YUZIP_EXTRACT_MAX_BYTES` | 64 GiB | 外层解压超过阈值时请求确认。内层包超过阈值时跳过并保留。 |
| `YUZIP_EXTRACT_MAX_RATIO` | 2000 | 限制异常压缩比，确认继续解压不会解除此限制。 |
| `YUZIP_EXTRACT_FREE_MARGIN` | 512 MiB | 检查输出目录可用空间时的预留量。 |
| `YUZIP_RUN_TIMEOUT` | 3600 秒 | 7-Zip 连续无输出的停滞超时，持续输出进度的任务会续期。 |

## 构建

在仓库根目录运行构建脚本。需要 Bash、curl、tar、xz、Python 3 和飞牛 [fnpack](https://developer.fnnas.com/docs/cli/fnpack)。脚本优先使用系统路径中的 `fnpack` 和 `python3`，找不到 `fnpack` 时再检查 `workdir/fnpack`。如果工具位于其他位置，可设置 `FNPACK` 和 `YUZIP_PY` 指向可执行文件。

```bash
# 默认同时构建 x86 和 ARM64
./build.sh

# 只构建 x86 的未签名调试包
YUZIP_ARCHS=x86 YUZIP_NOSIGN=1 ./build.sh
```

脚本按架构下载、校验 SHA-256 并缓存 7-Zip、fnOS Web SDK 和 Python 运行时，在 `stage-<arch>/` 生成打包目录，最终将 FPK 写入 `dist/`。

| 参数或变量 | 用途 |
|---|---|
| `./build.sh --deps-only` | 无需安装 `fnpack`，只准备依赖并缓存到 `workdir/deps/`。 |
| `./build.sh --clean` | 先移除 `dist/` 中旧的雨压缩 FPK，再构建。 |
| `YUZIP_ARCHS` | 用空格分隔要构建的架构，默认 `"x86 arm"`。 |
| `YUZIP_7Z_VER` | 指定 7-Zip 版本，默认 `26.06`。更换版本时，按构建架构提供压缩包的 SHA-256 小写值，变量名为 `YUZIP_7Z_SHA256_X64` 或 `YUZIP_7Z_SHA256_ARM64`。 |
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
python3 tools/test_trim_python.py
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

主回归套件覆盖 220 项，缺少 zstd 支持时会跳过相关用例。另有 45 项功能测试、8 项前端测试和 7 项卸载测试，覆盖自解压包验密、按账号保存设置、选择性解压、多层隐写包清理及卸载后保留或删除数据。完整检查流程见 [CI 配置](.github/workflows/ci.yml)。

## 项目结构

```
src/                 应用源码
  server.py          后端入口：加载 yuzip_server/ 分片，Unix Socket HTTP 服务
  yuzip_server/      后端模块，由 server.py 按顺序加载
    settings.py      用户设置、密码候选、自动匹配缓存和加密成员验证
    nested.py        递归解压、隐写包识别和清理
  app.js             前端运行时（由 app_modules/ 拼接生成，勿直接编辑）
  app_modules/       前端源码分片（按功能拆分，改动后运行 tools/build_appjs.py 重新生成 app.js）
  index.html         页面结构
  style.css          主题和响应式布局
  cmd-main           生命周期脚本模板（start/stop/status）
  manifest ui-config.json privilege.json resource.json
  i18n/              应用描述与多语言变更日志（desc/change_log，须与 manifest 同步）
  icons/             自备静态图标（ICON.PNG 64px、ICON_256.PNG 256px），替换后重新构建即生效
template/cmd/        fnpack 项目骨架的各生命周期脚本（含卸载保留/删除数据）
template/wizard/     卸载向导（选择保留/删除配置与数据）
build.sh             下载依赖 → 裁剪 Python → 生成 stage → 打包
tools/               测试脚本（功能回归、契约、分卷、卸载、拆包完整性）、基准脚本（bench-extract.py）与裁剪/生成工具
docs/screenshots/    README 界面截图（不参与打包）
```

以下是生成的 `stage-<arch>/` 打包目录。

```
manifest              INI，x86/arm 各一份
cmd/main              启停脚本（0 运行中 / 3 未运行）
config/privilege      run-as: package，用户名 com.yu.yuzip
config/resource       api-scope: trim.file.userAccess, trim.file.userAcl
app/ui/config         网关入口 /app/com-yu-yuzip + 文件关联 + 控制项权限
app/server.py         HTTP 后端入口（纯标准库，运行时加载 app/yuzip_server/ 分片）
app/yuzip_server/     HTTP 后端职责分片（随 server.py 一并安装）
app/www/              前端页面（app.js 已由源码分片生成）与 vendor/trimjs.js
app/bin/7zzs          静态 7-Zip（默认 26.06）
app/runtime/          内置 Python 3.12（对应架构）
wizard/uninstall      卸载数据处理选择
```

## 致谢

- [7-Zip](https://www.7-zip.org/)（Igor Pavlov）— 压缩引擎，包内 `app/bin/7z-License.txt` 为其许可证全文。
- [@trimjs/web-app](https://www.npmjs.com/package/@trimjs/web-app) — fnOS Web SDK。
- [python-build-standalone](https://github.com/astral-sh/python-build-standalone) — 内置 Python 运行时。
- [IP7z/7zip](https://github.com/ip7z/7zip) 与 [busybox](https://busybox.net/) 提供可复现的静态二进制来源。

## 许可证

本项目源码（`src/`、`build.sh`、`tools/`、`tools/tests-regress.py` 等测试脚本）以 MIT 发布，见 [LICENSE](LICENSE)。
包内捆绑的 7-Zip 二进制遵循其自身许可证（LGPL + unRAR restriction），不适用 MIT。

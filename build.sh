#!/bin/bash
# 从 src/ 构建 YuZip 的 FPK 安装包。
#
#   ./build.sh             构建 x86_64 + aarch64 两个包到 dist/
#   ./build.sh --clean     先清理 dist/ 里的旧产物
#   ./build.sh --deps-only 只下载/解压第三方二进制依赖
#
# 可选环境变量：
#   YUZIP_ARCHS=x86        只构建指定架构（空格分隔，如 "x86" 或 "x86 arm"；默认两个都构建）
#
# 依赖：bash、curl、tar、xz、python3，以及 fnOS 的
# `fnpack` 工具（获取方式见 README）。
set -euo pipefail
cd "$(dirname "$0")"

ROOT=$PWD
VERSION=$(grep -E '^version' src/manifest | head -1 | cut -d= -f2 | tr -d ' ')
SEVENZ_VER="${YUZIP_7Z_VER:-26.06}"
SDK_PKG=@trimjs/web-app
SDK_VER=0.7.0
# 内置 Python 运行时。
PYSTANDALONE_TAG=20261201
PYSTANDALONE_VER=3.12.16

PY=${YUZIP_PY:-$(command -v python3 || true)}
FNPACK=${FNPACK:-$ROOT/workdir/fnpack}
DEPS=$ROOT/workdir/deps

log() { printf '\033[1;34m==>\033[0m %s\n' "$*" >&2; }
die() { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

[ -n "$PY" ] || die "python3 not found; set YUZIP_PY"
([ -x "$FNPACK" ] || [ -f "$FNPACK" ]) || die "fnpack not found at $FNPACK (set FNPACK=/path/to/fnpack)"

if [ "${1:-}" = "--clean" ]; then
  log "removing dist/"
  rm -f dist/com.yu.yuzip-*.fpk
fi
mkdir -p dist "$DEPS"

# 依赖
fetch_sevenz() {
  local arch=$1
  local out=$DEPS/7z-${SEVENZ_VER}-${arch}
  if [ -s "$out/7zzs" ]; then echo "$out"; return 0; fi
  local tarball=$DEPS/7z-${SEVENZ_VER}-${arch}.tar.xz
  if [ ! -s "$tarball" ]; then
    log "downloading 7-Zip ${SEVENZ_VER} (${arch})"
    curl -fsSL --retry 3 -o "$tarball.part" \
      "https://github.com/ip7z/7zip/releases/download/${SEVENZ_VER}/7z${SEVENZ_VER/./}-linux-${arch}.tar.xz" \
      || curl -fsSL --retry 3 -o "$tarball.part" \
        "https://www.7-zip.org/a/7z$(echo $SEVENZ_VER | tr -d .)-linux-${arch}.tar.xz"
    mv "$tarball.part" "$tarball"
  fi
  [ -s "$out/7zzs" ] || { mkdir -p "$out"; tar -xJf "$tarball" -C "$out" 7zzs License.txt; }
  [ -s "$out/7zzs" ] || die "7zzs missing in $tarball"
  echo "$out"
}

fetch_sdk() {
  local tgz=$DEPS/trimjs-web-app-${SDK_VER}.tgz out=$DEPS/trimjs-${SDK_VER}
  if [ ! -s "$tgz" ]; then
    log "downloading ${SDK_PKG}@${SDK_VER}"
    curl -fsSL --retry 3 -o "$tgz.part" \
      "https://registry.npmjs.org/${SDK_PKG}/-/${SDK_PKG##*/}-${SDK_VER}.tgz"
    mv "$tgz.part" "$tgz"
  fi
  [ -s "$out/package/dist/index.js" ] || { mkdir -p "$out"; tar -xzf "$tgz" -C "$out"; }
  [ -s "$out/package/dist/index.js" ] || die "SDK bundle missing in $tgz"
  echo "$out/package/dist/index.js"
}

# 下载并裁剪自包含 Python 运行时内置进 FPK，免 install_dep_apps。
# 每个架构只能用对应平台二进制。
fetch_python() {
  local arch=$1
  local tarball=$DEPS/python/cpython-${PYSTANDALONE_VER}+${PYSTANDALONE_TAG}-${arch}-unknown-linux-gnu-install_only_stripped.tar.gz
  local raw=$DEPS/python/raw-${arch}
  local trimmed=$DEPS/python/trim-${arch}
  if [ -s "$trimmed/bin/python3.12" ]; then echo "$trimmed"; return 0; fi
  if [ ! -s "$tarball" ]; then
    log "downloading python-build-standalone (${arch})"
    mkdir -p "$DEPS/python"
    curl -fsSL --retry 3 -o "$tarball.part" \
      "https://github.com/astral-sh/python-build-standalone/releases/download/${PYSTANDALONE_TAG}/$(basename "$tarball")"
    mv "$tarball.part" "$tarball"
  fi
  if [ ! -s "$trimmed/bin/python3.12" ]; then
    mkdir -p "$raw"
    tar -xzf "$tarball" -C "$raw" --strip-components=1
    # 裁剪脚本进度走 stderr，避免污染命令替换的返回值。
    "$PY" tools/trim_python.py "$raw" "$trimmed" >&2
  fi
  echo "$trimmed"
}

ARCHS="${YUZIP_ARCHS:-x86 arm}"
SEVENZ_X64="" PY_X64="" SEVENZ_ARM64="" PY_ARM64=""
case " $ARCHS " in *" x86 "*) SEVENZ_X64=$(fetch_sevenz x64); PY_X64=$(fetch_python x86_64) ;; esac
case " $ARCHS " in *" arm "*) SEVENZ_ARM64=$(fetch_sevenz arm64); PY_ARM64=$(fetch_python aarch64) ;; esac
TRIMJS=$(fetch_sdk)
log "dependencies ready"

if [ "${1:-}" = "--deps-only" ]; then
  echo "7zzs x64:   $SEVENZ_X64/7zzs"
  echo "7zzs arm64: $SEVENZ_ARM64/7zzs"
  echo "trimjs:     $TRIMJS"
  echo "python x64: $PY_X64"
  echo "python arm: $PY_ARM64"
  exit 0
fi

# 暂存目录
# stage-<arch>/ 是 fnpack 要求的布局，生成物不纳入 git。
make_stage() {
  local st=$ROOT/stage-$1 platform=$2 sevenz=$3 pyruntime=$4
  local icondir=$ROOT/src/icons
  log "staging $st (platform=$platform)"

  rm -rf "$st"
  mkdir -p "$st"/{app/bin,app/ui/images,app/www/vendor,config,wizard}
  cp -R template/cmd "$st/cmd"
  # 不放 i18n/：manifest 用字面值，${common.*} 会致手机 App 安装失败。
  find "$st/cmd" -type f -exec chmod 755 {} +
  # 卸载向导：选择保留或删除配置。
  install -m 644 template/wizard/uninstall "$st/wizard/uninstall"

  install -m 644 src/server.py        "$st/app/server.py"
  # server.py 现在从 yuzip_server/ 合并职责模块，运行时须一并带上
  mkdir -p "$st/app/yuzip_server"
  install -m 644 src/yuzip_server/*.py "$st/app/yuzip_server/"
  install -m 644 src/app.js           "$st/app/www/app.js"
  install -m 644 src/index.html       "$st/app/www/index.html"
  install -m 644 src/style.css        "$st/app/www/style.css"
  install -m 644 "$TRIMJS"            "$st/app/www/vendor/trimjs.js"
  install -m 755 src/cmd-main         "$st/cmd/main"
  install -m 644 src/ui-config.json   "$st/app/ui/config"
  install -m 644 src/privilege.json   "$st/config/privilege"
  install -m 644 src/resource.json    "$st/config/resource"

  install -m 755 "$sevenz/7zzs"             "$st/app/bin/7zzs"
  install -m 644 "$sevenz/License.txt"      "$st/app/bin/7z-License.txt"

  # fnpack 只打包 app/ 等已知目录，安装后平铺为 $TRIM_APPDEST/runtime/。
  mkdir -p "$st/app/runtime"
  cp -R "$pyruntime"/bin "$pyruntime"/lib "$st/app/runtime/"
  find "$st/app/runtime" -type f -exec chmod 644 {} +
  chmod 755 "$st/app/runtime/bin/python3.12"

  sed "s/^platform *=.*/platform              = $platform/" src/manifest > "$st/manifest"
  chmod 644 "$st/manifest"

  # 图标取自 src/icons/，拷到 4 个固定位置（app/www/images 副本无人引用）。
  install -m 644 "$icondir/ICON.PNG"        "$st/ICON.PNG"
  install -m 644 "$icondir/ICON_256.PNG"    "$st/ICON_256.PNG"
  install -d "$st/app/ui/images"
  install -m 644 "$icondir/ICON.PNG"        "$st/app/ui/images/icon_64.png"
  install -m 644 "$icondir/ICON_256.PNG"    "$st/app/ui/images/icon_256.png"
  find "$st" -name '.DS_Store' -print0 | xargs -0 rm -f
}

case " $ARCHS " in *" x86 "*) make_stage x86 x86 "$SEVENZ_X64" "$PY_X64" ;; esac
case " $ARCHS " in *" arm "*) make_stage arm arm "$SEVENZ_ARM64" "$PY_ARM64" ;; esac

# 构建
# fnpack 自动用 cert import 的证书签名，无证书则退回 --nosign。
# YUZIP_NOSIGN=1 强制未签名。
CERT_STATUS=$("$FNPACK" cert status 2>&1 || true)
if [ -n "${YUZIP_NOSIGN:-}" ] || printf '%s' "$CERT_STATUS" | grep -q "not configured"; then
  SIGN_OPT="--nosign"
  log "building UNSIGNED packages (no developer certificate / YUZIP_NOSIGN set)"
else
  SIGN_OPT=""
  log "building SIGNED packages with the imported developer certificate"
fi

build_one() {
  local st=$1 arch=$2
  rm -f ./*.fpk
  "$FNPACK" build -d "$st" $SIGN_OPT >/dev/null
  # fnpack 按 appname 命名产物，取实际生成的文件。
  local out
  out=$(ls -t ./*.fpk 2>/dev/null | head -1)
  [ -n "$out" ] && [ -s "$out" ] || die "fnpack produced no package for $arch"
  mv "$out" "dist/com.yu.yuzip-${VERSION}-${arch}.fpk"
  log "built dist/com.yu.yuzip-${VERSION}-${arch}.fpk"
}

case " $ARCHS " in *" x86 "*) build_one stage-x86 x86 ;; esac
case " $ARCHS " in *" arm "*) build_one stage-arm arm ;; esac

echo
ls -lh dist/*.fpk

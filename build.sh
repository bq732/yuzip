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
PYSTANDALONE_TAG=20261201
PYSTANDALONE_VER=3.12.16

# 固定 sha256 防供应链漂移（与 CI 同一份）。
SHA_7Z_X64=2b539cf067b2ad48e1baa5093dbaa8818b73542d1222a0ffde9dc5f2922ea62e
SHA_7Z_ARM64=edcc408aacce77da5223728f2eceb5e9f6dc713b8a9df934ad21e2a7f7560627
SHA_TRIMJS=fbb0704664e9a5d23887183fb2132606e4fcd445b55d689840f2bb015fedb86a
SHA_PY_X64=9c494efad4224aa6f6ed2e0083ff26abd2a743c6698451fd99758974b453a617
SHA_PY_ARM64=75e8448caee1ad84d8ed3b923e7f48046da746b5f944acc9ff0834b5d27d4f67

verify_sha() {
  local file=$1 want=$2 got
  if command -v sha256sum >/dev/null 2>&1; then
    got=$(sha256sum "$file" | cut -d' ' -f1)
  else
    got=$(shasum -a 256 "$file" | cut -d' ' -f1)
  fi
  [ "$got" = "$want" ] || { rm -f "$file"; die "sha256 mismatch for $file: $got != $want"; }
}

PY=${YUZIP_PY:-$(command -v python3 || true)}
FNPACK=${FNPACK:-$(command -v fnpack || echo "$ROOT/workdir/fnpack")}
DEPS=$ROOT/workdir/deps

log() { printf '\033[1;34m==>\033[0m %s\n' "$*" >&2; }
die() { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

# 参数校验先于一切构建动作。
case "${1:-}" in
  ""|--clean|--deps-only) ;;
  *) die "unknown option: $1（用法：./build.sh [--clean|--deps-only]）" ;;
esac

[ -n "$PY" ] || die "python3 not found; set YUZIP_PY"
if [ "${1:-}" != "--deps-only" ]; then
  [ -x "$FNPACK" ] || die "fnpack not found at $FNPACK (set FNPACK=/path/to/fnpack)"
fi

ARCHS="${YUZIP_ARCHS:-x86 arm}"
[[ "$ARCHS" =~ ^[[:blank:]]*(x86|arm)([[:blank:]]+(x86|arm))*[[:blank:]]*$ ]] || die "YUZIP_ARCHS expects x86 or arm"
ARCHS=${ARCHS//$'\t'/ }
if [ "${1:-}" = "--clean" ]; then
  log "removing dist/"
  rm -f dist/com.yu.yuzip-*.fpk
fi
mkdir -p dist "$DEPS"

fetch_sevenz() {
  local arch=$1
  local out=$DEPS/7z-${SEVENZ_VER}-${arch}
  local tarball=$DEPS/7z-${SEVENZ_VER}-${arch}.tar.xz
  local sha=$SHA_7Z_X64
  [ "$arch" = arm64 ] && sha=$SHA_7Z_ARM64
  if [ "$SEVENZ_VER" != 26.06 ]; then
    local key=YUZIP_7Z_SHA256_X64
    [ "$arch" = arm64 ] && key=YUZIP_7Z_SHA256_ARM64
    sha=${!key:-}
    [[ "$sha" =~ ^[a-f0-9]{64}$ ]] || die "set $key for 7-Zip $SEVENZ_VER"
  fi
  if [ ! -s "$tarball" ]; then
    log "downloading 7-Zip ${SEVENZ_VER} (${arch})"
    curl -fsSL --retry 3 -o "$tarball.part" \
      "https://github.com/ip7z/7zip/releases/download/${SEVENZ_VER}/7z${SEVENZ_VER/./}-linux-${arch}.tar.xz" \
      || curl -fsSL --retry 3 -o "$tarball.part" \
        "https://www.7-zip.org/a/7z$(echo $SEVENZ_VER | tr -d .)-linux-${arch}.tar.xz"
    mv "$tarball.part" "$tarball"
  fi
  verify_sha "$tarball" "$sha"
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
  verify_sha "$tgz" "$SHA_TRIMJS"
  [ -s "$out/package/dist/index.js" ] || { mkdir -p "$out"; tar -xzf "$tgz" -C "$out"; }
  [ -s "$out/package/dist/index.js" ] || die "SDK bundle missing in $tgz"
  echo "$out/package/dist/index.js"
}

# 自包含 Python；每个架构仅用对应平台二进制。
fetch_python() {
  local arch=$1
  local tarball=$DEPS/python/cpython-${PYSTANDALONE_VER}+${PYSTANDALONE_TAG}-${arch}-unknown-linux-gnu-install_only_stripped.tar.gz
  local raw=$DEPS/python/raw-${arch}
  local trimmed=$DEPS/python/trim-${arch}
  local sha=$SHA_PY_X64
  [ "$arch" = aarch64 ] && sha=$SHA_PY_ARM64
  if [ ! -s "$tarball" ]; then
    log "downloading python-build-standalone (${arch})"
    mkdir -p "$DEPS/python"
    curl -fsSL --retry 3 -o "$tarball.part" \
      "https://github.com/astral-sh/python-build-standalone/releases/download/${PYSTANDALONE_TAG}/$(basename "$tarball")"
    mv "$tarball.part" "$tarball"
  fi
  verify_sha "$tarball" "$sha"
  if [ ! -s "$trimmed/bin/python3.12" ]; then
    mkdir -p "$raw"
    tar -xzf "$tarball" -C "$raw" --strip-components=1
    # 进度走 stderr，免污染命令替换返回值。
    "$PY" tools/trim_python.py "$raw" "$trimmed" >&2
  fi
  echo "$trimmed"
}

SEVENZ_X64="" PY_X64="" SEVENZ_ARM64="" PY_ARM64=""
case " $ARCHS " in *" x86 "*) SEVENZ_X64=$(fetch_sevenz x64); PY_X64=$(fetch_python x86_64) ;; esac
case " $ARCHS " in *" arm "*) SEVENZ_ARM64=$(fetch_sevenz arm64); PY_ARM64=$(fetch_python aarch64) ;; esac
TRIMJS=$(fetch_sdk)
log "dependencies ready"

if [ "${1:-}" = "--deps-only" ]; then
  [ -z "$SEVENZ_X64" ] || echo "7zzs x64:   $SEVENZ_X64/7zzs"
  [ -z "$SEVENZ_ARM64" ] || echo "7zzs arm64: $SEVENZ_ARM64/7zzs"
  echo "trimjs:     $TRIMJS"
  [ -z "$PY_X64" ] || echo "python x64: $PY_X64"
  [ -z "$PY_ARM64" ] || echo "python arm: $PY_ARM64"
  exit 0
fi

# 打包前校验 app.js 与分片一致，防直接改生成物导致漂移（同 CI）。
log "checking app.js is in sync with app_modules/"
"$PY" - "$ROOT" <<'PY'
import os, sys
root = sys.argv[1]
modules = os.path.join(root, "src", "app_modules")
names = sorted(n for n in os.listdir(modules) if n.endswith(".js"))
if not names:
    sys.exit("app_modules/ 没有分片文件")
with open(os.path.join(root, "src", "app.js"), encoding="utf-8") as fh:
    current = fh.read()
rebuilt = "\n".join(open(os.path.join(modules, n), encoding="utf-8").read() for n in names)
if rebuilt != current:
    sys.exit("src/app.js 与分片拼接结果不一致：请运行 tools/build_appjs.py 重新生成")
PY

# stage-<arch>/ 为 fnpack 要求布局，产物不入库。
make_stage() {
  local st=$ROOT/stage-$1 platform=$2 sevenz=$3 pyruntime=$4
  local icondir=$ROOT/src/icons
  log "staging $st (platform=$platform)"

  rm -rf "$st"
  mkdir -p "$st"/{app/bin,app/ui/images,app/www/vendor,config,wizard}
  cp -R template/cmd "$st/cmd"
  # 不放 i18n：${common.*} 会致手机 App 安装失败。
  find "$st/cmd" -type f -exec chmod 755 {} +
  install -m 644 template/wizard/uninstall "$st/wizard/uninstall"

  install -m 644 src/server.py        "$st/app/server.py"
  # 运行时须带上合并的职责模块。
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

  # fnpack 只打包已知目录，安装后平铺到 $TRIM_APPDEST/runtime/。
  mkdir -p "$st/app/runtime"
  cp -R "$pyruntime"/bin "$pyruntime"/lib "$st/app/runtime/"
  find "$st/app/runtime" -type f -exec chmod 644 {} +
  chmod 755 "$st/app/runtime/bin/python3.12"

  sed "s/^platform *=.*/platform              = $platform/" src/manifest > "$st/manifest"
  chmod 644 "$st/manifest"

  install -m 644 "$icondir/ICON.PNG"        "$st/ICON.PNG"
  install -m 644 "$icondir/ICON_256.PNG"    "$st/ICON_256.PNG"
  install -d "$st/app/ui/images"
  install -m 644 "$icondir/ICON.PNG"        "$st/app/ui/images/icon_64.png"
  install -m 644 "$icondir/ICON_256.PNG"    "$st/app/ui/images/icon_256.png"
  find "$st" -name '.DS_Store' -print0 | xargs -0 rm -f
}

case " $ARCHS " in *" x86 "*) make_stage x86 x86 "$SEVENZ_X64" "$PY_X64" ;; esac
case " $ARCHS " in *" arm "*) make_stage arm arm "$SEVENZ_ARM64" "$PY_ARM64" ;; esac

# fnpack 用已导入证书签名；无证书退回 --nosign，YUZIP_NOSIGN=1 强制未签名。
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
  # 只移走本次新生成的 .fpk，不误删无关文件。
  local before
  before=$(ls ./*.fpk 2>/dev/null || true)
  "$FNPACK" build -d "$st" $SIGN_OPT >/dev/null
  local out="" f
  for f in ./*.fpk; do
    [ -f "$f" ] || continue
    case "\n$before\n" in *"\n$f\n"*) continue ;; esac
    out=$f
  done
  [ -n "$out" ] && [ -s "$out" ] || die "fnpack produced no package for $arch"
  mv "$out" "dist/com.yu.yuzip-${VERSION}-${arch}.fpk"
  log "built dist/com.yu.yuzip-${VERSION}-${arch}.fpk"
}

case " $ARCHS " in *" x86 "*) build_one stage-x86 x86 ;; esac
case " $ARCHS " in *" arm "*) build_one stage-arm arm ;; esac

echo
ls -lh dist/*.fpk

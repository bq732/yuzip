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
# 第三方依赖版本/校验和统一来自 deps.lock.sh（与 CI 同一份），避免双份漂移。
source "$ROOT/deps.lock.sh"
# 运行时文件名用的 Python 次版本（如 3.12），从单一来源 PYSTANDALONE_VER 派生；升级 Python 只需改 deps.lock.sh。
PY_MINOR="${PYSTANDALONE_VER%.*}"
SEVENZ_VER="${YUZIP_7Z_VER:-$SEVENZ_VER}"

file_sha() {
  local file=$1
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | cut -d' ' -f1
  else
    shasum -a 256 "$file" | cut -d' ' -f1
  fi
}

verify_sha() {
  local file=$1 want=$2 got
  got=$(file_sha "$file")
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

fetch_fncli() {
  local arch=$1 sha=$SHA_FNCLI_X64
  [ "$arch" = arm64 ] && sha=$SHA_FNCLI_ARM64
  local name="fnos-cli-$FNCLI_VER-linux-$arch.gz" src=fnnas-labs/fnos-cli-skill
  local dir="$DEPS/fnos-cli-$FNCLI_VER"
  mkdir -p "$dir"
  if [ ! -s "$dir/$name" ]; then
    curl -fsSL --retry 3 -o "$dir/$name.part" "https://github.com/$src/releases/download/v$FNCLI_VER/$name" ||
      curl -fsSL --retry 3 -o "$dir/$name.part" "https://registry.npmmirror.com/-/binary/fnos-cli/v$FNCLI_VER/$name"
    mv "$dir/$name.part" "$dir/$name"
  fi
  verify_sha "$dir/$name" "$sha"
  gzip -dc "$dir/$name" > "$dir/$arch"
  for name in LICENSE THIRD_PARTY_NOTICES.txt; do
    if [ ! -s "$dir/$name" ]; then
      curl -fsSL --retry 3 -o "$dir/$name.part" "https://raw.githubusercontent.com/$src/$FNCLI_DOC_REV/$name"
      mv "$dir/$name.part" "$dir/$name"
    fi
    sha=$SHA_FNCLI_LICENSE
    [ "$name" = THIRD_PARTY_NOTICES.txt ] && sha=$SHA_FNCLI_NOTICES
    verify_sha "$dir/$name" "$sha"
  done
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
  # 缓存需随版本/裁剪脚本/校验和失效；否则升级 Python 或改 trim_python.py 后仍静默用旧运行时。
  local stamp=$trimmed/.trim-stamp
  local want="$PYSTANDALONE_VER|$PYSTANDALONE_TAG|$sha|$(file_sha tools/trim_python.py)"
  if [ ! -s "$trimmed/bin/python${PY_MINOR}" ] || [ "$(cat "$stamp" 2>/dev/null || true)" != "$want" ]; then
    rm -rf "$trimmed"
    mkdir -p "$raw"
    tar -xzf "$tarball" -C "$raw" --strip-components=1
    # 进度走 stderr，免污染命令替换返回值。
    "$PY" tools/trim_python.py "$raw" "$trimmed" >&2
    printf '%s\n' "$want" > "$stamp"
  fi
  echo "$trimmed"
}

aes_arch_ok() {
  local file=$1 want=$2
  "$PY" - "$file" "$want" <<'PY'
import struct, sys
path, want = sys.argv[1], sys.argv[2]
try:
    with open(path, "rb") as f:
        head = f.read(20)
except OSError:
    sys.exit(1)
if len(head) < 20 or head[:4] != b"\x7fELF" or head[4] != 2 or head[5] != 1:
    sys.exit(1)
machine = struct.unpack("<H", head[18:20])[0]
expected = {"x64": 62, "arm64": 183}[want]
sys.exit(0 if machine == expected else 1)
PY
}

prepare_aes_lib() {
  local arch=$1 cpu=x64 dir dest built triple
  [ "$arch" = arm ] && cpu=arm64
  [ "$cpu" = arm64 ] && triple=aarch64-unknown-linux-gnu || triple=x86_64-unknown-linux-gnu
  dir="$DEPS/yuzip-aes/lib/$cpu"
  dest="$dir/libyuzip_aes.so"
  if [ -s "$dest" ] && ! aes_arch_ok "$dest" "$cpu"; then
    die "existing yuzip-aes library has wrong architecture: $dest"
  fi
  if [ ! -s "$dest" ]; then
    mkdir -p "$dir"
    built="$ROOT/rust/yuzip-aes/target/$triple/release/libyuzip_aes.so"
    if command -v cargo >/dev/null 2>&1; then
      log "building yuzip-aes native kernel ($cpu)"
      (cd "$ROOT/rust/yuzip-aes" && cargo build --release --locked --target "$triple") >&2 || die "yuzip-aes build failed"
      [ -s "$built" ] || die "yuzip-aes build output missing: $built"
    else
      die "missing yuzip-aes native library: $dest (build rust/yuzip-aes before packaging)"
    fi
    aes_arch_ok "$built" "$cpu" || die "yuzip-aes library architecture mismatch: expected $cpu"
    cp "$built" "$dest"
  fi
  if [ "$arch" = arm ]; then AES_LIB_ARM64=$dest; else AES_LIB_X64=$dest; fi
}

SEVENZ_X64="" PY_X64="" SEVENZ_ARM64="" PY_ARM64=""
case " $ARCHS " in *" x86 "*) SEVENZ_X64=$(fetch_sevenz x64); PY_X64=$(fetch_python x86_64) ;; esac
case " $ARCHS " in *" arm "*) SEVENZ_ARM64=$(fetch_sevenz arm64); PY_ARM64=$(fetch_python aarch64) ;; esac
[ -z "$SEVENZ_X64" ] || fetch_fncli x64
[ -z "$SEVENZ_ARM64" ] || fetch_fncli arm64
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

AES_LIB_X64="" AES_LIB_ARM64=""
case " $ARCHS " in *" x86 "*) prepare_aes_lib x86 ;; esac
case " $ARCHS " in *" arm "*) prepare_aes_lib arm ;; esac

# 打包前校验 app.js 与分片一致，防直接改生成物导致漂移（同 CI）。
log "checking app.js is in sync with app_modules/"
"$PY" "$ROOT/tools/build_appjs.py" --check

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

  local cli="$DEPS/fnos-cli-$FNCLI_VER" cpu=x64
  [ "$platform" = arm ] && cpu=arm64
  install -m 755 "$cli/$cpu" "$st/app/bin/fnos-cli"
  install -m 644 "$cli/LICENSE" "$st/app/bin/fnos-cli-LICENSE"
  install -m 644 "$cli/THIRD_PARTY_NOTICES.txt" "$st/app/bin/fnos-cli-NOTICES.txt"
  install -m 755 "$sevenz/7zzs"             "$st/app/bin/7zzs"
  install -m 644 "$sevenz/License.txt"      "$st/app/bin/7z-License.txt"
  local aeslib=$AES_LIB_X64
  [ "$platform" = arm ] && aeslib=$AES_LIB_ARM64
  install -m 644 "$aeslib"                  "$st/app/bin/libyuzip_aes.so"

  # fnpack 只打包已知目录，安装后平铺到 $TRIM_APPDEST/runtime/。
  mkdir -p "$st/app/runtime"
  cp -R "$pyruntime"/bin "$pyruntime"/lib "$st/app/runtime/"
  find "$st/app/runtime" -type f -exec chmod 644 {} +
  chmod 755 "$st/app/runtime/bin/python${PY_MINOR}"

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
# 判断依据：cert status 退出码非 0 表示证书不可用；但 fnpack 各版本的输出文案可能变化，
# 故保留原有字符串匹配并扩展关键词作为兜底。两者任一命中即按未签名处理（保守，签名路径行为不变）。
if CERT_STATUS=$("$FNPACK" cert status 2>&1); then
  CERT_RC=0
else
  CERT_RC=$?
fi
if [ -n "${YUZIP_NOSIGN:-}" ] || [ "$CERT_RC" -ne 0 ] \
   || printf '%s' "$CERT_STATUS" | grep -Eiq "not configured|no certificate|unsigned"; then
  SIGN_OPT="--nosign"
  log "building UNSIGNED packages (no developer certificate / YUZIP_NOSIGN set)"
else
  SIGN_OPT=""
  log "building SIGNED packages with the imported developer certificate"
fi

build_one() {
  local st=$1 arch=$2
  # 只移走本次新生成的 .fpk，不误删无关文件。
  # 用「文件名 + sha256」逐项精确比对（不能把文件名拼成字符串再 case 匹配：双引号内的
  # \n 是字面量，且文件名含通配符/空格时会误判；同名覆盖场景靠内容变化识别）。
  # 不用关联数组，兼容 macOS 自带 bash 3.2。
  local f b i hit
  local -a before_names=() before_shas=() new_pkgs=()
  for f in ./*.fpk; do
    [ -f "$f" ] || continue
    before_names+=("$f")
    before_shas+=("$(file_sha "$f")")
  done
  "$FNPACK" build -d "$st" $SIGN_OPT >/dev/null
  for f in ./*.fpk; do
    [ -f "$f" ] || continue
    hit=0
    for ((i = 0; i < ${#before_names[@]}; i++)); do
      if [ "${before_names[$i]}" = "$f" ] && [ "${before_shas[$i]}" = "$(file_sha "$f")" ]; then
        hit=1
        break
      fi
    done
    [ "$hit" = 1 ] || new_pkgs+=("$f")
  done
  local out=""
  for f in "${new_pkgs[@]}"; do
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

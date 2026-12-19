#!/system/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2025-2026 jjh138792
# MirageForge: https://github.com/jjh138792/MirageForge

SKIPUNZIP=1

unzip -o "$ZIPFILE" "module.prop" -d "$MODPATH" >&2 || abort "! 错误：无法读取 module.prop"

MOD_VER=$(grep_prop version "$MODPATH/module.prop")
MOD_CODE=$(grep_prop versionCode "$MODPATH/module.prop")

ui_print "========================================================"
ui_print "   蜃楼工坊 · MirageForge $MOD_VER (Build $MOD_CODE)     "
ui_print "========================================================"
ui_print "- 设备架构: $ARCH ($ABI) | Android API: $API"

if [ "$API" -lt 26 ]; then
  abort "! 错误：MirageForge 仅支持 Android 8.0 (API 26) 及以上版本"
fi

ui_print "- 正在解压模块核心组件与光学液态玻璃 WebUI 资源..."
unzip -o "$ZIPFILE" \
  "module.prop" \
  "action.sh" \
  "service.sh" \
  "uninstall.sh" \
  "bin/*" \
  "zygisk/*" \
  "webroot/*" \
  -d "$MODPATH" >&2 || abort "! 解压模块文件失败，请检查刷入包完整性"

if [ ! -f "$MODPATH/zygisk/$ABI.so" ]; then
  abort "! 错误：未找到适配当前架构 ($ABI) 的 Zygisk 引擎库"
fi
case "$ARCH" in
  arm|arm64) rm -f "$MODPATH/zygisk/x86.so" "$MODPATH/zygisk/x86_64.so" 2>/dev/null ;;
  x86|x64)   rm -f "$MODPATH/zygisk/arm64-v8a.so" "$MODPATH/zygisk/armeabi-v7a.so" 2>/dev/null ;;
esac
ui_print "- 已就绪 Zygisk 引擎 ($MOD_VER): zygisk/$ABI.so"

mkdir -p "$MODPATH/bin"
if [ -f "$MODPATH/bin/$ABI/mirageforge_cli" ]; then
  mv -f "$MODPATH/bin/$ABI/mirageforge_cli" "$MODPATH/bin/mirageforge_cli"
fi
rm -rf "$MODPATH/bin/arm64-v8a" "$MODPATH/bin/armeabi-v7a" "$MODPATH/bin/x86_64" "$MODPATH/bin/x86" 2>/dev/null

if [ ! -f "$MODPATH/bin/mirageforge_cli" ]; then
  abort "! 错误：未找到适配当前架构 ($ABI) 的 Rust mirageforge_cli"
fi

chmod 0755 "$MODPATH/bin/mirageforge_cli"
chcon u:object_r:system_file:s0 "$MODPATH/bin/mirageforge_cli" 2>/dev/null

ui_print "- 正在通过 Rust mirageforge_cli ($MOD_VER) 同步全息模板库..."
"$MODPATH/bin/mirageforge_cli" init
"$MODPATH/bin/mirageforge_cli" sync >/dev/null 2>&1

set_perm_recursive "$MODPATH/zygisk" 0 0 0755 0644
set_perm_recursive "$MODPATH/bin" 0 0 0755 0755
set_perm_recursive "$MODPATH/webroot" 0 0 0755 0644
set_perm "$MODPATH/action.sh" 0 0 0755
set_perm "$MODPATH/service.sh" 0 0 0755
set_perm "$MODPATH/uninstall.sh" 0 0 0755

ui_print "- MirageForge $MOD_VER 安装完成！重启设备后生效。"

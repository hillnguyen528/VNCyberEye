#!/bin/sh
# Chặn TRƯỚC khi chạy trên macOS bằng Santa (github.com/northpolesec/santa).
#   sudo ./santa-block.sh /path/to/binary [...]
# Mỗi binary mẫu (lấy từ máy thử nghiệm) → rule SIGNINGID nếu có chữ ký, ngược lại → rule BINARY (sha256).
# Không dùng TEAMID để tránh chặn nhầm cả ứng dụng desktop cùng nhà phát hành.
# Bản npm (chạy bằng node) KHÔNG chặn được bằng Santa → chặn ở registry npm nội bộ + DNS/proxy.
# Môi trường nhiều máy: đưa các rule này vào sync server (Workshop/Moroz) thay vì chạy tay.
set -eu
command -v santactl >/dev/null || { echo "Chưa cài Santa"; exit 1; }
for BIN in "$@"; do
  BIN=$(python3 -c 'import os,sys;print(os.path.realpath(sys.argv[1]))' "$BIN")
  INFO=$(codesign -dv --verbose=2 "$BIN" 2>&1 || true)
  TEAM=$(printf '%s\n' "$INFO" | sed -n 's/^TeamIdentifier=//p')
  IDENT=$(printf '%s\n' "$INFO" | sed -n 's/^Identifier=//p')
  if [ -n "$TEAM" ] && [ "$TEAM" != "not set" ] && [ -n "$IDENT" ]; then
    santactl rule --block --signingid --identifier "$TEAM:$IDENT" \
      --message "CyberEye-aiguard: công cụ AI này không được phép theo chính sách của đơn vị"
    echo "Chặn SIGNINGID $TEAM:$IDENT ($BIN)"
  else
    santactl rule --block --path "$BIN" \
      --message "CyberEye-aiguard: công cụ AI này không được phép theo chính sách của đơn vị"
    echo "Chặn BINARY $(shasum -a 256 "$BIN" | cut -d' ' -f1) ($BIN)"
  fi
done

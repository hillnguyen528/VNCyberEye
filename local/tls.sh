#!/bin/sh
# Chứng chỉ HTTPS cho bản local: https://vncybereye.localhost (Traefik local, giống kiến trúc máy chủ).
#   - CA riêng "VNCyberEye Local CA" bị GIỚI HẠN TÊN (nameConstraints): chỉ ký được cho localhost / *.localhost / 127.x.
#     → tin CA này trên máy mình không mở đường giả mạo trang thật nào (khác với tin CA của Wazuh).
#   - Chứng chỉ máy chủ cho vncybereye.localhost, localhost, 127.0.0.1 (hạn 397 ngày; chạy lại script khi gần hết hạn).
# Tệp ra: local/tls/ (KHÔNG commit). Chạy lại nhiều lần không sao; setup.sh --local tự gọi.
# Tuỳ chọn (một lần, để trình duyệt không cảnh báo): security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db local/tls/ca.pem
set -eu
cd "$(dirname "$0")"
HOST=vncybereye.localhost
D=tls; mkdir -p $D; chmod 700 $D
if [ ! -f $D/ca.pem ]; then
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out $D/ca-key.pem 2>/dev/null
  openssl req -x509 -new -key $D/ca-key.pem -sha256 -days 3650 -subj "/O=VNCyberEye/CN=VNCyberEye Local CA (chỉ localhost)" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "nameConstraints=critical,permitted;DNS:localhost,permitted;IP:127.0.0.0/255.0.0.0" -out $D/ca.pem
  echo "   CA local: đã tạo local/tls/ca.pem (chỉ ký được cho localhost)"
fi
if [ ! -f $D/soc.pem ] || ! openssl x509 -in $D/soc.pem -noout -checkend 2592000 >/dev/null || ! openssl x509 -in $D/soc.pem -noout -ext subjectAltName | grep -q "DNS:$HOST"; then
  T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out $D/soc-key.pem 2>/dev/null
  printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:%s,DNS:localhost,IP:127.0.0.1\n' $HOST > "$T/ext"
  openssl req -new -key $D/soc-key.pem -subj "/O=VNCyberEye/CN=$HOST" -out "$T/csr" 2>/dev/null
  openssl x509 -req -in "$T/csr" -CA $D/ca.pem -CAkey $D/ca-key.pem -CAcreateserial -CAserial "$T/srl" -days 397 -sha256 -extfile "$T/ext" -out $D/soc.pem 2>/dev/null
  openssl verify -CAfile $D/ca.pem $D/soc.pem >/dev/null
  echo "   chứng chỉ $HOST: đã cấp (hạn 397 ngày)"
fi
chmod 600 $D/*-key.pem; chmod 644 $D/ca.pem $D/soc.pem
# Traefik trong container đọc khoá (Docker Desktop không giữ quyền chủ sở hữu); khoá chỉ dùng cho localhost
chmod 644 $D/soc-key.pem

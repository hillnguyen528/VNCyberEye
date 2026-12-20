# Cấu hình thiết bị mạng gửi syslog

Thay `<MÁY_CHỦ>` bằng IP nội bộ của máy chủ VNCyberEye. Nguồn: `DEV_HOWTO` trong `vncybereye/public/app.js` (trên giao diện có nút **Cách bật** sinh sẵn lệnh với đúng địa chỉ). Dòng có `vncybereye-test` là dòng thử; máy chủ nhận được thì thiết bị hiện "đã gửi dòng thử".

## Cisco IOS / IOS-XE
```
configure terminal
logging host <MÁY_CHỦ>
logging trap informational
login on-failure log
login on-success log
archive
 log config
  logging enable
  notify syslog
end
send log vncybereye-test
```

## MikroTik RouterOS
```
/system logging action add name=vncybereye target=remote remote=<MÁY_CHỦ> remote-port=514
/system logging add topics=info action=vncybereye
/system logging add topics=warning action=vncybereye
/system logging add topics=error action=vncybereye
/system logging add topics=account action=vncybereye
:log warning "vncybereye-test"
```

## FortiGate
```
config log syslogd setting
    set status enable
    set server "<MÁY_CHỦ>"
    set port 514
    set mode udp
end
```
Kiểm tra: đăng nhập quản trị một lần rồi xem bảng thiết bị.

## Huawei (VRP)
```
system-view
info-center enable
info-center loghost <MÁY_CHỦ>
info-center source default channel loghost log level informational
return
save
```

## Linux / OpenWrt / thiết bị có rsyslog
```
echo '*.info @<MÁY_CHỦ>:514' | sudo tee /etc/rsyslog.d/90-vncybereye.conf
sudo systemctl restart rsyslog
logger vncybereye-test
```

## DrayTek, TP-Link, Ubiquiti… (cấu hình qua web)
Vào mục System / Syslog (hoặc Log / Remote log): máy chủ syslog `<MÁY_CHỦ>`, cổng `514`, giao thức UDP, mức Information (hoặc Notice). Lưu, rồi đăng nhập quản trị lại một lần để thiết bị sinh nhật ký.

## Không thấy thiết bị
1. IP của thiết bị có nằm trong `SYSLOG_ALLOWED_IPS` không? Wazuh bỏ qua gói tin từ IP ngoài danh sách mà không báo lỗi.
2. Cổng `514/udp` của `wazuh.manager` đã mở và tường lửa cho qua chưa? Trên máy chủ: `tcpdump -ni any udp port 514` để xem gói tin có tới không.
3. Thiết bị có gửi qua máy chủ syslog trung gian không? Nếu có, thiết bị sẽ hiện dưới IP của máy trung gian.
4. Trang *Bảo vệ hệ thống* báo "Chưa bật bộ nhận syslog": chưa chạy `manager_conf.py` hoặc chưa tạo lại `wazuh.manager`.

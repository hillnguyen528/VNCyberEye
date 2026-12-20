# Cấu hình Zeek cho VNCyberEye: log JSON, tên trường dùng "_" (id_orig_h) để tương thích Wazuh
@load local
redef LogAscii::use_json = T;
redef LogAscii::json_timestamps = JSON::TS_ISO8601;
redef Log::default_scope_sep = "_";
redef Log::default_rotation_interval = 1hr;

// Bảng từ ngữ tiếng Việt + hướng dẫn xử lý cho Bảng điều khiển SOC. Dữ liệu thuần (không DOM) → kiểm thử được bằng node.
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.VI = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  // Mức độ Wazuh 0–15 → 4 nhóm, ĐÚNG thang của Wazuh dashboard (Thấp 0–6, Trung bình 7–11, Cao 12–14, Nghiêm trọng 15+)
  function severity(level) {
    const l = +level || 0;
    if (l >= 15) return { key: 'crit', name: 'Nghiêm trọng', hint: 'Cần xử lý ngay' };
    if (l >= 12) return { key: 'high', name: 'Cao', hint: 'Xử lý ngay trong ngày' };
    if (l >= 7) return { key: 'med', name: 'Trung bình', hint: 'Theo dõi, kiểm tra khi có thời gian' };
    return { key: 'low', name: 'Thấp', hint: 'Ghi nhận thông tin' };
  }

  // MITRE ATT&CK — 14 giai đoạn (đủ cả bộ Enterprise)
  const TACTICS = {
    'Reconnaissance': 'Trinh sát', 'Resource Development': 'Chuẩn bị hạ tầng tấn công', 'Initial Access': 'Xâm nhập ban đầu',
    'Execution': 'Thực thi mã', 'Persistence': 'Duy trì hiện diện', 'Privilege Escalation': 'Leo thang đặc quyền',
    'Defense Evasion': 'Né tránh phòng thủ', 'Credential Access': 'Đánh cắp thông tin đăng nhập', 'Discovery': 'Dò xét hệ thống',
    'Lateral Movement': 'Lây lan sang máy khác', 'Collection': 'Thu thập dữ liệu', 'Command and Control': 'Điều khiển từ xa (C2)',
    'Exfiltration': 'Đưa dữ liệu ra ngoài', 'Impact': 'Phá hoại / gây gián đoạn',
  };
  // Kỹ thuật hay gặp trong luật VNCyberEye + bộ luật Wazuh mặc định
  const TECHNIQUES = {
    T1110: 'Dò mật khẩu', 'T1110.001': 'Đoán mật khẩu', 'T1110.003': 'Thử một mật khẩu trên nhiều tài khoản', T1078: 'Dùng tài khoản hợp lệ',
    T1190: 'Khai thác ứng dụng công khai trên Internet', T1046: 'Quét dịch vụ mạng', T1595: 'Quét chủ động từ bên ngoài',
    T1071: 'Liên lạc điều khiển qua giao thức ứng dụng', 'T1071.001': 'Liên lạc điều khiển qua web (HTTP)', 'T1071.004': 'Liên lạc điều khiển qua DNS',
    T1048: 'Đưa dữ liệu ra qua kênh khác', T1567: 'Đưa dữ liệu ra qua dịch vụ web', T1059: 'Chạy lệnh / script', 'T1059.004': 'Chạy lệnh Unix shell',
    T1083: 'Dò file và thư mục', T1105: 'Tải công cụ từ ngoài vào', T1005: 'Lấy dữ liệu trên máy', 'T1562.001': 'Tắt / sửa công cụ bảo vệ',
    'T1505.003': 'Cài web shell', T1505: 'Cài thành phần máy chủ độc hại', T1021: 'Truy cập dịch vụ từ xa', 'T1021.004': 'Truy cập từ xa qua SSH',
    T1098: 'Sửa đổi tài khoản', 'T1548.003': 'Lạm dụng sudo', T1548: 'Lạm dụng cơ chế nâng quyền', T1053: 'Tác vụ chạy định kỳ',
    'T1053.003': 'Tác vụ định kỳ (cron)', T1543: 'Tạo / sửa dịch vụ hệ thống', T1136: 'Tạo tài khoản mới', T1070: 'Xoá dấu vết',
    'T1070.004': 'Xoá file để xoá dấu vết', T1485: 'Xoá dữ liệu', T1486: 'Mã hoá dữ liệu đòi tiền chuộc', T1489: 'Dừng dịch vụ',
    T1499: 'Tấn công từ chối dịch vụ', T1203: 'Khai thác phần mềm phía người dùng', T1204: 'Lừa người dùng chạy mã', T1566: 'Lừa đảo qua email (phishing)',
    T1040: 'Nghe lén mạng', T1557: 'Chặn giữa đường truyền', T1018: 'Dò máy trong mạng', T1082: 'Dò thông tin hệ thống', T1087: 'Dò tài khoản',
    T1003: 'Lấy mật khẩu từ hệ điều hành', T1552: 'Tìm mật khẩu lưu trong file', 'T1552.001': 'Mật khẩu lưu trong file', T1556: 'Sửa cơ chế xác thực',
    T1574: 'Chiếm luồng thực thi', T1547: 'Tự chạy khi khởi động', T1036: 'Giả mạo tên / vị trí file', T1027: 'Che giấu mã độc', T1112: 'Sửa registry',
    T1569: 'Chạy qua dịch vụ hệ thống', T1210: 'Khai thác dịch vụ từ xa', T1133: 'Truy cập từ xa qua dịch vụ bên ngoài', T1199: 'Lợi dụng đối tác tin cậy',
  };
  function technique(id) { return TECHNIQUES[id] || ('Kỹ thuật ' + id); }
  function tactic(name) { return TACTICS[name] || name; }

  // Loại cảnh báo Suricata (classification.config chuẩn)
  const SURICATA = {
    'Attempted Administrator Privilege Gain': 'Cố chiếm quyền quản trị', 'Attempted User Privilege Gain': 'Cố chiếm quyền người dùng',
    'Successful Administrator Privilege Gain': 'Đã chiếm quyền quản trị', 'Successful User Privilege Gain': 'Đã chiếm quyền người dùng',
    'Web Application Attack': 'Tấn công ứng dụng web', 'Attempted Information Leak': 'Cố lấy thông tin', 'Information Leak': 'Lộ thông tin',
    'Large Scale Information Leak': 'Lộ thông tin quy mô lớn', 'Detection of a Network Scan': 'Phát hiện quét mạng', 'Attempted Denial of Service': 'Cố tấn công từ chối dịch vụ',
    'Denial of Service': 'Tấn công từ chối dịch vụ', 'Executable code was detected': 'Phát hiện mã thực thi', 'A Network Trojan was detected': 'Phát hiện mã độc (trojan) trên mạng',
    'A suspicious filename was detected': 'Tên file đáng ngờ', 'A suspicious string was detected': 'Chuỗi đáng ngờ', 'A client was using an unusual port': 'Máy dùng cổng bất thường',
    'Detection of a non-standard protocol or event': 'Giao thức / sự kiện không chuẩn', 'Decode of an RPC Query': 'Giải mã truy vấn RPC', 'Generic Protocol Command Decode': 'Lệnh giao thức chung',
    'Potentially Bad Traffic': 'Lưu lượng có thể nguy hiểm', 'Misc activity': 'Hoạt động khác', 'Misc Attack': 'Tấn công khác', 'Not Suspicious Traffic': 'Lưu lượng bình thường',
    'Unknown Traffic': 'Lưu lượng chưa rõ', 'Attempted Login': 'Cố đăng nhập', 'Login': 'Đăng nhập', 'Default Username and Password Login Attempt': 'Thử đăng nhập bằng tài khoản mặc định',
    'Malware Command and Control Activity Detected': 'Mã độc liên lạc máy chủ điều khiển', 'Possibly Unwanted Program Detected': 'Phần mềm có thể không mong muốn',
    'Exploit Kit Activity Detected': 'Bộ công cụ khai thác', 'Crypto Currency Mining Activity Detected': 'Đào tiền ảo', 'Targeted Malicious Activity was Detected': 'Tấn công có chủ đích',
    'Device Retrieving External IP Address Detected': 'Thiết bị dò địa chỉ IP công cộng', 'Domain Observed Used for C2 Detected': 'Tên miền dùng cho điều khiển từ xa',
    'Successful Credential Theft Detected': 'Đã bị lấy cắp thông tin đăng nhập', 'access to a potentially vulnerable web application': 'Truy cập ứng dụng web có thể có lỗ hổng',
    'Sensitive Data was Transmitted Across the Network': 'Dữ liệu nhạy cảm truyền qua mạng', 'Inappropriate Content was Detected': 'Nội dung không phù hợp',
    'Potential Corporate Privacy Violation': 'Có thể vi phạm quyền riêng tư của công ty', 'Detection of a Denial of Service Attack': 'Phát hiện tấn công từ chối dịch vụ',
    'Attempt to login by a default username and password': 'Thử đăng nhập bằng tài khoản mặc định', 'Network Trojan was detected': 'Phát hiện mã độc trên mạng',
  };
  function suricataCategory(c) { return SURICATA[c] || c; }

  // Nhãn trường dữ liệu hiển thị trong "Thông tin chính" (theo thứ tự)
  const FIELDS = [
    ['agent.name', 'Máy ghi nhận'], ['agent.ip', 'IP của máy'],
    ['data.aiguard.gateway.user', 'Người dùng'], ['data.aiguard.gateway.department', 'Phòng ban'], ['data.aiguard.gateway.site', 'Trang AI'],
    ['data.aiguard.gateway.provider', 'Dịch vụ AI'], ['data.aiguard.gateway.kind_vi', 'Loại nội dung'], ['data.aiguard.dlp.top_rule', 'Luật dữ liệu đã khớp'],
    ['data.aiguard.dlp.top_level', 'Độ mật'], ['data.aiguard.result_vi', 'Lý do'], ['data.aiguard.gateway.client_ip', 'IP người dùng'],
    ['data.srcip', 'IP nguồn'], ['data.src_ip', 'IP nguồn'], ['data.id_orig_h', 'IP nguồn'], ['data.src_port', 'Cổng nguồn'],
    ['data.dest_ip', 'IP đích'], ['data.id_resp_h', 'IP đích'], ['data.dest_port', 'Cổng đích'], ['data.id_resp_p', 'Cổng đích'],
    ['data.srcuser', 'Tài khoản nguồn'], ['data.dstuser', 'Tài khoản đích'], ['data.user', 'Tài khoản'],
    ['data.alert.signature', 'Dấu hiệu (Suricata)'], ['data.alert.category', 'Loại tấn công'],
    ['data.method', 'Phương thức HTTP'], ['data.host', 'Tên miền web'], ['data.uri', 'Đường dẫn web'], ['data.url', 'Đường dẫn web'], ['data.status_code', 'Mã phản hồi HTTP'],
    ['data.user_agent', 'Trình duyệt / công cụ'], ['data.query', 'Tên miền được hỏi (DNS)'], ['data.auth_attempts', 'Số lần thử đăng nhập'],
    ['data.auth_success', 'Đăng nhập thành công'], ['data.client', 'Phần mềm SSH của kẻ kết nối'], ['data.conn_state', 'Trạng thái kết nối'],
    ['syscheck.path', 'File bị thay đổi'], ['syscheck.event', 'Kiểu thay đổi'], ['syscheck.uname_after', 'Chủ sở hữu file'], ['syscheck.diff', 'Nội dung thay đổi'],
    // auditd (gói Máy chủ Linux / Máy chủ web): chương trình, đủ câu lệnh, ai đăng nhập, quyền thực tế
    ['data.audit.exe', 'Chương trình'], ['data.audit.execve', 'Câu lệnh'], ['data.audit.file.name', 'Tệp bị tác động'], ['data.audit.cwd', 'Thư mục làm việc'],
    ['data.audit.auid', 'Người đăng nhập (auid)'], ['data.audit.euid', 'Chạy với quyền (euid)'], ['data.audit.key', 'Luật ghi nhận'],
    ['data.sca.policy', 'Bộ tiêu chuẩn'], ['data.sca.check.title', 'Mục kiểm tra'], ['data.sca.check.result', 'Kết quả kiểm tra'],
    ['rule.id', 'Mã luật'], ['rule.level', 'Mức (0–15)'], ['location', 'Nguồn log'], ['decoder.name', 'Bộ giải mã'],
  ];
  const VALUES = {
    'true': 'có', 'false': 'không', added: 'thêm mới', modified: 'sửa đổi', deleted: 'xoá', passed: 'đạt', failed: 'không đạt', 'not applicable': 'không áp dụng',
    active: 'Đang hoạt động', disconnected: 'Mất kết nối', pending: 'Đang chờ', never_connected: 'Chưa từng kết nối',
    block: 'chặn', redact: 'che dữ liệu', alert: 'ghi nhận', allow: 'cho phép',
    S0: 'Có yêu cầu, không phản hồi', SF: 'Kết nối bình thường', REJ: 'Bị từ chối', RSTO: 'Bên gửi ngắt', RSTR: 'Bên nhận ngắt', OTH: 'Khác', S1: 'Đã bắt tay, chưa đóng',
  };
  function value(field, v) {
    if (v === null || v === undefined) return '';
    if (Array.isArray(v)) return v.map(x => value(field, x)).join(', ');
    if (field === 'data.alert.category') return suricataCategory(String(v));
    // auditd: a0 a1 … (đối số có khoảng trắng bị auditd ghi dạng hex → giải ra cho người đọc, đánh dấu "(giải mã)")
    if (field === 'data.audit.execve' && typeof v === 'object') return Object.keys(v).filter(k => /^a\d+$/.test(k)).sort((x, y) => x.slice(1) - y.slice(1)).map(k => {
      const x = String(v[k]); if (!/^(?:[0-9A-F]{2}){4,}$/.test(x)) return x;
      // auditd chỉ ghi hex khi đối số có khoảng trắng / " / ký tự ngoài ASCII → chỉ nhận bản giải mã đúng kiểu đó, không có ký tự điều khiển
      // (đối số thường toàn chữ số như PID 12345678 cũng "giống hex": giải ra ký tự điều khiển → giữ nguyên)
      try { const d = decodeURIComponent(x.replace(/../g, '%$&')); return /[\x00-\x08\x0b-\x1f\x7f]/.test(d) || !/[ "\t\n]|[^\x00-\x7f]/.test(d) ? x : d + ' (giải mã)'; } catch (e) { return x; } }).join(' ');
    if (field === 'data.audit.auid' && String(v) === '4294967295') return 'không có (dịch vụ hệ thống, chưa đăng nhập)';
    if (field === 'data.audit.euid' && String(v) === '0') return 'root (0)';
    const s = String(v);
    return Object.prototype.hasOwnProperty.call(VALUES, s) && !/ip|port|uri|url|path|query|host|signature|user/.test(field) ? VALUES[s] : s;
  }
  const AGENT_STATUS = { active: ['Đang hoạt động', 'on'], disconnected: ['Mất kết nối', 'off'], pending: ['Đang chờ', 'wait'], never_connected: ['Chưa từng kết nối', 'wait'] };
  function agentStatus(s) { return AGENT_STATUS[s] || ['Không rõ', 'wait']; }

  // Lỗ hổng (CVSS) — cùng 4 màu với cảnh báo
  const VULN_SEV = { Critical: { key: 'crit', name: 'Nghiêm trọng' }, High: { key: 'high', name: 'Cao' }, Medium: { key: 'med', name: 'Trung bình' }, Low: { key: 'low', name: 'Thấp' } };
  function vulnSev(s) { return VULN_SEV[s] || { key: 'low', name: 'Chưa phân loại' }; }

  // Tiến trình của Wazuh manager: tên kỹ thuật → việc nó làm (trang Tình trạng hệ thống)
  const DAEMONS = {
    'wazuh-analysisd': 'Phân tích log, sinh cảnh báo', 'wazuh-remoted': 'Nhận dữ liệu từ các máy', 'wazuh-authd': 'Đăng ký máy mới',
    'wazuh-db': 'Cơ sở dữ liệu nội bộ', 'wazuh-modulesd': 'Quét lỗ hổng, kiểm kê, cấu hình an toàn', 'wazuh-apid': 'API quản trị',
    'wazuh-logcollector': 'Đọc log trên máy chủ', 'wazuh-syscheckd': 'Toàn vẹn tệp trên máy chủ', 'wazuh-monitord': 'Theo dõi trạng thái máy',
    'wazuh-execd': 'Phản ứng tự động', 'wazuh-clusterd': 'Cụm nhiều máy chủ phân tích', 'wazuh-integratord': 'Gửi cảnh báo sang hệ thống khác',
    'wazuh-maild': 'Gửi email cảnh báo', 'wazuh-csyslogd': 'Chuyển tiếp syslog', 'wazuh-agentlessd': 'Giám sát không cần agent', 'wazuh-reportd': 'Báo cáo định kỳ', 'wazuh-dbd': 'Ghi cảnh báo vào CSDL ngoài',
  };
  // Tiến trình BẮT BUỘC chạy; các tiến trình còn lại tắt là bình thường nếu không dùng tính năng đó
  const DAEMONS_REQUIRED = ['wazuh-analysisd', 'wazuh-remoted', 'wazuh-db', 'wazuh-modulesd', 'wazuh-apid', 'wazuh-authd'];
  const FIM_EVENT = { added: ['Thêm mới', 'low'], modified: ['Sửa đổi', 'med'], deleted: ['Xoá', 'high'] };

  // Giải thích + việc cần làm, theo nhóm luật / MITRE (khớp điều kiện đầu tiên)
  const PLAYBOOKS = [
    { test: a => a.rule.id === '100218' || (has(a, 'authentication_success') && has(a, 'vce_alert')),
      title: 'Kẻ tấn công đã đăng nhập được sau khi dò mật khẩu',
      what: 'Một địa chỉ IP thử nhiều mật khẩu rồi đăng nhập THÀNH CÔNG. Tài khoản này coi như đã bị chiếm.',
      todo: ['Khoá hoặc đổi mật khẩu tài khoản bị đăng nhập ngay.', 'Chặn IP nguồn trên tường lửa.', 'Kiểm tra máy đích: phiên đăng nhập đang mở, lệnh đã chạy, file mới tạo.', 'Báo cáo sự cố cho người phụ trách.'] },
    // gói bảo vệ (wazuh/vncybereye_packs_rules.xml): đặt TRƯỚC các mẫu chung (tấn công web, toàn vẹn tệp) vì cụ thể hơn
    { test: a => has(a, 'webshell') || (has(a, 'web_exec') && +a.rule.level >= 8),
      title: 'Nghi máy chủ web bị cài cửa hậu (webshell)',
      what: 'Tệp mã chạy được vừa xuất hiện / bị sửa trong thư mục website, hoặc chính máy chủ web vừa chạy lệnh hệ thống. Kẻ tấn công thường tải tệp này lên qua lỗi của website rồi dùng nó để điều khiển máy chủ.',
      todo: ['Xem đường dẫn tệp / lệnh trong "Thông tin chính". Hỏi người phụ trách website: có cập nhật nào lúc này không?', 'Nếu không có kế hoạch thay đổi: sao lưu tệp làm bằng chứng rồi gỡ khỏi thư mục web.', 'Lọc mọi cảnh báo trên máy này 24 giờ qua: lệnh lạ, kết nối ra ngoài, tài khoản mới.', 'Tìm lỗi tải tệp lên của website (thư mục tải lên không được chạy mã) và vá; đổi mật khẩu quản trị website và cơ sở dữ liệu.'] },
    { test: a => has(a, 'defense_evasion'),
      title: 'Có người tắt bảo vệ / giám sát trên máy chủ',
      what: 'Lệnh dừng dịch vụ ghi nhận, Wazuh agent, tường lửa hoặc xoá luật ghi nhận vừa được chạy bằng quyền root. Kẻ tấn công thường làm vậy ngay trước khi hành động để không bị thấy.',
      todo: ['Xem người đăng nhập (auid) và phiên: có phải quản trị viên đang bảo trì theo kế hoạch?', 'Nếu không: bật lại dịch vụ ngay, khoá tài khoản đã chạy lệnh, đổi mật khẩu.', 'Xem các cảnh báo khác trên máy quanh thời điểm này (máy có thể ngừng gửi dữ liệu ngay sau đó).'] },
    { test: a => has(a, 'privilege_escalation') || has(a, 'account_changed') || has(a, 'rootkit'),
      title: 'Thay đổi quyền / tài khoản trên máy chủ',
      what: 'Tệp tài khoản, cấu hình sudo, bit SUID hoặc mô-đun nhân vừa bị thay đổi. Đây là cách phổ biến để giữ quyền root lâu dài hoặc ẩn mã độc.',
      todo: ['Xem chương trình và người đăng nhập (auid) đã thay đổi.', 'Đối chiếu với yêu cầu thay đổi đã duyệt (tạo tài khoản, cài phần mềm).', 'Không có kế hoạch: khôi phục tệp từ bản sao lưu, khoá tài khoản liên quan, coi máy như đã bị xâm nhập.'] },
    { test: a => has(a, 'persistence'),
      title: 'Cài chương trình tự chạy hoặc cửa hậu đăng nhập',
      what: 'Lịch chạy tự động (cron), dịch vụ hệ thống hoặc khoá đăng nhập SSH vừa được thêm / sửa. Kẻ tấn công dùng cách này để quay lại máy bất cứ lúc nào.',
      todo: ['Xem nội dung thay đổi (phần thay đổi của tệp nếu có) và ai đã làm.', 'Khoá SSH lạ: gỡ ngay khỏi authorized_keys, đổi mật khẩu tài khoản đó.', 'Lịch chạy / dịch vụ lạ: tắt, sao lưu làm bằng chứng, tìm chương trình nó gọi tới.'] },
    { test: a => has(a, 'pack_installed'),
      title: 'Tình trạng cài gói bảo vệ',
      what: 'Máy báo kết quả cài phần chạy trên máy của gói bảo vệ. Mức thấp = đã cài xong; mức trung bình = chưa xong, lý do nằm trong bản ghi gốc (why=…).',
      todo: ['Đã xong (mức thấp): không cần làm gì, máy chuyển sang "Đã cài" trên trang Bảo vệ hệ thống.', 'Chưa xong: đọc lý do (why=…), làm theo hướng dẫn trên trang Bảo vệ hệ thống rồi chạy lại lệnh cài.'] },
    { test: a => mitre(a, 'T1110') || has(a, 'authentication_failures') || has(a, 'authentication_failed') || has(a, 'invalid_login'),
      title: 'Có người đang dò mật khẩu',
      what: 'Nhiều lần đăng nhập sai liên tiếp từ cùng một nguồn — dấu hiệu dò mật khẩu tự động (brute force).',
      todo: ['Xem IP nguồn: bên trong công ty hay ngoài Internet?', 'Chặn IP nếu không phải người dùng thật.', 'Kiểm tra có lần đăng nhập THÀNH CÔNG nào từ IP này không (lọc theo IP).', 'Bật khoá tài khoản sau nhiều lần sai, dùng khoá SSH thay mật khẩu.'] },
    { test: a => has(a, 'ai_usage'),
      title: 'Dữ liệu nhạy cảm bị đưa lên dịch vụ AI',
      what: 'CyberEye-aiguard phát hiện câu hỏi, văn bản dán hoặc file gửi tới dịch vụ AI có chứa dữ liệu không được phép (tài liệu mật, mật khẩu, khoá truy cập…). Nếu bị chặn hoặc đã che thì dữ liệu CHƯA ra ngoài.',
      todo: ['Xem người dùng và luật dữ liệu đã khớp.', 'Nếu là tài liệu MẬT/TỐI MẬT: trao đổi với người dùng, nhắc quy định bảo vệ bí mật.', 'Nếu cùng người bị chặn nhiều lần: báo trưởng bộ phận.', 'Nếu nội dung đã đi ra (chỉ ghi nhận): đổi ngay mật khẩu / khoá bị lộ.'] },
    { test: a => mitre(a, 'T1190') || has(a, 'web_attack') || has(a, 'sql_injection') || has(a, 'attack'),
      title: 'Tấn công vào ứng dụng web',
      what: 'Yêu cầu gửi tới máy chủ web chứa mẫu tấn công (chèn câu lệnh SQL, đọc file trái phép…). Cần xem máy chủ web có trả lời thành công (mã 200) hay không.',
      todo: ['Xem mã phản hồi: 200 = có thể đã thành công, 403/404 = bị từ chối.', 'Chặn IP nguồn.', 'Kiểm tra log ứng dụng và cơ sở dữ liệu quanh thời điểm này.', 'Báo nhóm phát triển vá lỗi (dùng truy vấn tham số hoá, kiểm tra đường dẫn).'] },
    { test: a => has(a, 'syscheck') || has(a, 'ossec') && /integrity|checksum/i.test(a.rule.description || ''),
      title: 'File quan trọng bị thay đổi',
      what: 'Giám sát toàn vẹn file (FIM) thấy một file được thêm, sửa hoặc xoá. Nếu là file trong thư mục web (ví dụ: .php mới) thì có thể là web shell.',
      todo: ['Xem file nào, ai sở hữu, thay đổi lúc nào.', 'Nếu không có kế hoạch thay đổi: cách ly file, so với bản sao lưu.', 'File .php lạ trong thư mục web: coi như máy chủ đã bị xâm nhập.'] },
    { test: a => mitre(a, 'T1046') || mitre(a, 'T1595') || has(a, 'recon') || has(a, 'scan'),
      title: 'Bị quét dò cổng / dịch vụ',
      what: 'Một máy đang thử kết nối hàng loạt cổng hoặc máy — thường là bước trinh sát trước khi tấn công.',
      todo: ['Xem IP nguồn ở trong hay ngoài mạng.', 'Chặn IP nếu là bên ngoài.', 'Nếu là máy nội bộ: kiểm tra máy đó có bị nhiễm mã độc không.', 'Theo dõi các cảnh báo tiếp theo từ cùng IP.'] },
    { test: a => mitre(a, 'T1048') || mitre(a, 'T1071.004') || /dns.*tunnel|tunnel.*dns|đường hầm dns/i.test(a.rule.description || ''),
      title: 'Nghi rò rỉ dữ liệu qua DNS',
      what: 'Tên miền truy vấn dài và ngẫu nhiên bất thường — cách mã độc giấu dữ liệu trong truy vấn DNS để đưa ra ngoài.',
      todo: ['Xác định máy gửi truy vấn.', 'Cách ly máy khỏi mạng.', 'Chặn tên miền gốc trên DNS nội bộ.', 'Tìm tiến trình tạo truy vấn trên máy.'] },
    { test: a => mitre(a, 'T1071') || mitre(a, 'T1071.001') || has(a, 'malware') || /beacon|c2/i.test(a.rule.description || ''),
      title: 'Máy có dấu hiệu bị điều khiển từ xa',
      what: 'Máy liên lạc đều đặn với một máy chủ lạ (beacon) — dấu hiệu nhiễm mã độc đang chờ lệnh.',
      todo: ['Cách ly máy khỏi mạng ngay.', 'Chặn địa chỉ máy chủ điều khiển.', 'Kiểm tra các máy khác có liên lạc cùng địa chỉ không.', 'Thu thập bằng chứng trước khi cài lại máy.'] },
    { test: a => has(a, 'sca'),
      title: 'Cấu hình chưa đạt chuẩn an toàn',
      what: 'Kiểm tra cấu hình bảo mật định kỳ (SCA) thấy một mục chưa đạt so với bộ tiêu chuẩn (CIS…).',
      todo: ['Đọc mục kiểm tra và cách khắc phục trong bản ghi gốc.', 'Lên kế hoạch sửa cấu hình, ưu tiên máy công khai ra Internet.'] },
  ];
  const DEFAULT_PB = (lv) => lv >= 10
    ? { title: 'Sự kiện mức cao cần kiểm tra', what: 'Wazuh đánh giá sự kiện này có rủi ro cao.', todo: ['Đọc mô tả và bản ghi gốc.', 'Xác định máy, người dùng, địa chỉ liên quan.', 'Lọc các cảnh báo khác cùng nguồn để xem bức tranh đầy đủ.'] }
    : { title: 'Sự kiện ghi nhận', what: 'Sự kiện mức thấp, chủ yếu để theo dõi và làm ngữ cảnh khi điều tra.', todo: ['Không cần xử lý riêng, trừ khi đi kèm cảnh báo mức cao từ cùng nguồn.'] };
  function has(a, g) { return (a.rule.groups || []).includes(g); }
  function mitre(a, id) { return ((a.rule.mitre && a.rule.mitre.id) || []).includes(id); }
  function playbook(a) {
    for (const p of PLAYBOOKS) if (p.test(a)) return p;
    return DEFAULT_PB(+a.rule.level || 0);
  }

  // Xử lý cảnh báo (hàng đợi): trạng thái + kết luận khi đóng (theo cách Sentinel: sự cố thật / báo nhầm / đúng nhưng vô hại)
  const XL_STATUS = { moi: 'Mới', dang: 'Đang xử lý', dong: 'Đã đóng' };
  const XL_KL = { that: 'Sự cố thật', nham: 'Báo nhầm', vo_hai: 'Vô hại (đúng nhưng không nguy hiểm)' };

  // Thời gian tiếng Việt, giờ Việt Nam
  const TZ = 'Asia/Ho_Chi_Minh';
  function time(t, withDate = true) {
    const d = new Date(t);
    if (isNaN(d)) return '';
    if (withDate === 'short') return d.toLocaleString('vi-VN', { timeZone: TZ, hour: '2-digit', minute: '2-digit', day: '2-digit', month: '2-digit', hour12: false });
    return d.toLocaleString('vi-VN', Object.assign({ timeZone: TZ, hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false },
      withDate ? { day: '2-digit', month: '2-digit', year: 'numeric' } : {}));
  }
  function ago(t, now = Date.now()) {
    const s = Math.round((now - new Date(t)) / 1000);
    if (!isFinite(s)) return '';
    if (s < 60) return 'vừa xong';
    if (s < 3600) return Math.floor(s / 60) + ' phút trước';
    if (s < 86400) return Math.floor(s / 3600) + ' giờ trước';
    return Math.floor(s / 86400) + ' ngày trước';
  }
  const num = (n) => (+n || 0).toLocaleString('vi-VN');

  // Kịch bản tấn công mô phỏng (khớp mo-phong/kich-ban/*.sh)
  const SCENARIOS = [
    ['01', 'Quét cổng', 'Kẻ tấn công quét các máy trong mạng nội bộ.', { group: 'recon' }],
    ['02', 'Dò mật khẩu SSH', 'Thử hàng loạt mật khẩu vào máy chủ SSH, cuối cùng đăng nhập được.', { q: 'SSH' }],
    ['03', 'Chèn câu lệnh SQL', 'Tấn công trang web nội bộ bằng SQL Injection.', { group: 'web_attack' }],
    ['04', 'Đọc file trái phép', 'Dùng ../ để đọc file ngoài thư mục web (path traversal).', { q: 'traversal' }],
    ['05', 'Rò dữ liệu qua DNS', 'Máy nhân viên giấu dữ liệu trong truy vấn DNS.', { q: 'DNS' }],
    ['06', 'Mã độc liên lạc C2', 'Máy nhân viên bị nhiễm, liên lạc đều đặn với máy chủ điều khiển.', { group: 'malware' }],
    ['07', 'Mật khẩu gửi dạng rõ', 'Đăng nhập web qua HTTP không mã hoá, mật khẩu lộ trên đường truyền.', { q: 'mật khẩu' }],
    ['08', 'Cài web shell', 'Tải file .php độc lên máy chủ web rồi chạy lệnh.', { group: 'syscheck' }],
    ['09', 'Rò dữ liệu qua AI', 'Nhân viên đưa tài liệu mật, mật khẩu lên ChatGPT / API AI; CyberEye-aiguard che và chặn.', { group: 'ai_usage' }],
  ];

  return { XL_STATUS, XL_KL, vulnSev, DAEMONS, DAEMONS_REQUIRED, FIM_EVENT, severity, tactic, technique, suricataCategory, FIELDS, value, agentStatus, playbook, PLAYBOOKS, time, ago, num, SCENARIOS, TACTICS, TECHNIQUES };
});

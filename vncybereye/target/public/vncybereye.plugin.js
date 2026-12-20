/* VNCyberEye — plugin giao diện cho Wazuh dashboard. Tệp sinh bởi vncybereye/build.py: KHÔNG sửa tay. */
(function () {
  var PAGES = [["tong-quan", "Tổng quan", false], ["canh-bao", "Cảnh báo", false], ["may", "Máy giám sát", false], ["bao-ve", "Bảo vệ hệ thống", false], ["them-may", "Thêm máy giám sát", true], ["lo-hong", "Lỗ hổng", false], ["cau-hinh", "Cấu hình an toàn", false], ["toan-ven-tep", "Toàn vẹn tệp", false], ["ai", "Kiểm soát AI", false], ["quy-tac", "Quy tắc phát hiện", false], ["giam-sat", "Cấu hình giám sát", false], ["nhat-ky", "Nhật ký hoạt động", false], ["chinh-sach-ai", "Chính sách AI", false], ["cai-dat", "Cài đặt chung", false], ["he-thong", "Tình trạng hệ thống", false], ["huong-dan", "Hướng dẫn", false]];
  var pub = function () { return (window.__osdPublicPath__ && window.__osdPublicPath__.vncybereye) || ''; };
  function css() {
    if (document.getElementById('vce-css')) return;
    var l = document.createElement('link'); l.id = 'vce-css'; l.rel = 'stylesheet'; l.href = pub() + 'vce.css?v=b943940f65'; document.head.appendChild(l);
  }
  function libs() {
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
    
    // VNCyberEye — các trang quản trị tiếng Việt CHẠY TRONG Wazuh dashboard (plugin vncybereye). Không framework, không build.
    // Mỗi trang là một ứng dụng trong menu của Wazuh; dùng chung phiên đăng nhập, khung, menu, sáng/tối của Wazuh.
    // Mọi chữ hiển thị là tiếng Việt; dữ liệu gốc (log, tên máy…) được đánh dấu data-raw để kiểm thử phân biệt với chữ giao diện.
    (() => {
      'use strict';
      const V = window.VI;
      const $ = (s, el = document) => el.querySelector(s);
      let API = '/api/vncybereye/', PUB = '', CORE = null, PAGE = 'tong-quan';
      const state = { h: +(localStorage.getItem('soc_h') || 0), me: null, filters: {}, timer: 0 };   // h = 0: dùng mặc định trong Cài đặt chung
      const TITLES = { 'tong-quan': 'Tổng quan', 'canh-bao': 'Cảnh báo', may: 'Máy giám sát', 'them-may': 'Thêm máy giám sát', 'lo-hong': 'Lỗ hổng',
        'cau-hinh': 'Cấu hình an toàn', 'toan-ven-tep': 'Toàn vẹn tệp', ai: 'Kiểm soát AI', 'he-thong': 'Tình trạng hệ thống', 'huong-dan': 'Hướng dẫn',
        'quy-tac': 'Quy tắc phát hiện', 'giam-sat': 'Cấu hình giám sát', 'nhat-ky': 'Nhật ký hoạt động', 'chinh-sach-ai': 'Chính sách AI', 'cai-dat': 'Cài đặt chung', 'bao-ve': 'Bảo vệ hệ thống' };
      const NO_RANGE = ['may', 'bao-ve', 'them-may', 'lo-hong', 'cau-hinh', 'he-thong', 'huong-dan', 'quy-tac', 'giam-sat', 'chinh-sach-ai', 'cai-dat'];   // trang không phụ thuộc khoảng thời gian
      const AUTO = ['tong-quan', 'ai', 'may', 'he-thong'];   // tự làm mới 30 giây
    
      // ---------- tiện ích DOM (không dùng innerHTML cho dữ liệu) ----------
      function h(tag, attrs, ...kids) {
        const el = document.createElement(tag);
        for (const [k, v] of Object.entries(attrs || {})) {
          if (v === undefined || v === null || v === false) continue;
          if (k === 'class') el.className = v;
          else if (k === 'style') el.style.cssText = v;   // CSSOM: không vướng CSP style-src 'self' như thuộc tính style
          else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
          else if (k === 'raw') { if (v) el.dataset.raw = '1'; }
          else if (k === 'href' && /^#\//.test(v)) {   // liên kết giữa các trang VNCyberEye → chuyển trang trong Wazuh, không tải lại
            const to = v.slice(2);
            el.setAttribute('href', CORE ? CORE.http.basePath.prepend('/app/vce-' + to.split('/')[0]) + (to.includes('/') ? '#/' + to.split('/')[1] : '') : v);
            el.addEventListener('click', (e) => { if (e.button === 0 && !e.metaKey && !e.ctrlKey && !e.shiftKey) { e.preventDefault(); go(to); } });
          }
          else el.setAttribute(k, v === true ? '' : v);
        }
        for (const c of kids.flat(Infinity)) if (c !== null && c !== undefined && c !== false) el.append(c instanceof Node ? c : document.createTextNode(String(c)));
        return el;
      }
      const raw = (text, tag = 'span') => h(tag, { raw: true }, text);
      const icon = (id) => { const NS = 'http://www.w3.org/2000/svg'; const s = document.createElementNS(NS, 'svg'); s.setAttribute('class', 'i');
        const u = document.createElementNS(NS, 'use'); u.setAttribute('href', PUB + 'icons.svg#' + id); s.append(u); return s; };
      function toast(msg) { const t = $('#toast'); t.textContent = msg; t.hidden = false; clearTimeout(toast.t); toast.t = setTimeout(() => { t.hidden = true; }, 3500); }
      const card = (title, ...kids) => h('div', { class: 'card' }, h('h2', {}, ...[].concat(title)), ...kids);
      const meter = (pct) => h('div', { class: 'meter ' + (pct < 50 ? 'bad' : pct < 75 ? 'warn' : '') }, h('i', { style: `width:${Math.max(2, Math.min(100, pct))}%` }));
      // replaceChildren(null) in ra chữ "null" → luôn lọc phần tử rỗng
      const put = (el, ...kids) => el.replaceChildren(...kids.flat().filter(k => k !== null && k !== undefined && k !== false));
      const host = (n) => (n === 'wazuh.manager' ? 'Máy chủ SOC (cảm biến mạng)' : n);
      const lvBadge = (level) => { const s = V.severity(level); return h('span', { class: 'lv ' + s.key, title: 'Mức ' + level + '/15' }, s.name); };
    
      async function api(path, opts = {}) {
        // osd-xsrf: Wazuh dashboard bắt buộc cho mọi yêu cầu thay đổi (chống CSRF)
        const r = await fetch(API + path, Object.assign({ credentials: 'same-origin', headers: { 'osd-xsrf': 'true', 'Content-Type': 'application/json' } }, opts));
        if (r.status === 401) { location.reload(); throw new Error('Chưa đăng nhập'); }   // hết phiên → Wazuh đưa về trang đăng nhập
        const j = await r.json().catch(() => ({}));
        if (!r.ok) { const e = new Error(j.error || j.message || ('Lỗi ' + r.status)); e.status = r.status; e.code = j.code; throw e; }
        return j;
      }
    
      // ---------- gắn vào Wazuh dashboard ----------
      // Khung kiểu IBM Carbon "UI Shell" (như IBM QRadar): thanh đầu tối 48px + menu bên. Khung gốc của Wazuh được ẩn trên các trang
      // VNCyberEye (đăng ký chromeless) cho gọn; các tính năng gốc vẫn ở "Wazuh nâng cao" (cùng phiên đăng nhập, cùng nền tảng).
      const NAV = [['Giám sát', [['tong-quan', 'home'], ['canh-bao', 'bell']]], ['Tài sản', [['may', 'server'], ['bao-ve', 'lock'], ['lo-hong', 'bug'], ['cau-hinh', 'check'], ['toan-ven-tep', 'file']]],
        ['Kiểm soát', [['ai', 'ai']]], ['Thiết lập', [['quy-tac', 'rule'], ['giam-sat', 'gear'], ['chinh-sach-ai', 'shield'], ['cai-dat', 'sliders']]], ['Hệ thống', [['nhat-ky', 'log'], ['he-thong', 'pulse'], ['huong-dan', 'book']]]];
      function shell(el) {
        const bp = (p) => CORE.http.basePath.prepend(p);
        // Tài khoản ở góc phải ngoài cùng (chuẩn Carbon UI Shell / IBM Cloud / Microsoft 365): bong bóng chữ viết tắt + tên, vai trò (màn hình rộng)
        const userBtn = h('button', { class: 'sh-act sh-userbtn', id: 'sh-user', 'aria-haspopup': 'true', 'aria-expanded': 'false', 'aria-controls': 'sh-menu', title: 'Tài khoản',
          onclick: (e) => menuToggle(undefined, e.detail === 0) }, h('span', { class: 'sh-av', id: 'sh-av', 'aria-hidden': 'true', raw: true }), h('span', { class: 'sr-only' }, 'Tài khoản: '), h('span', { class: 'sh-id' }, h('b', { id: 'sh-uname', raw: true }), h('small', { id: 'sh-urole' })));
        let rail = false; try { rail = !!localStorage.getItem('vce_rail'); } catch (e) { /* bỏ qua */ }
        put(el, h('div', { class: 'vce' + (rail ? ' rail' : ''), 'data-theme': CORE.uiSettings.get('theme:darkMode') ? 'dark' : 'light' },
          h('header', { class: 'sh-h', role: 'banner' },
            h('button', { class: 'sh-act sh-burger', 'aria-label': 'Thu gọn hoặc mở rộng danh mục trang', title: 'Thu gọn / mở rộng danh mục',
              onclick: () => { const v = $('.vce'); if (innerWidth <= 1056) v.classList.toggle('nav-open'); else { const r = v.classList.toggle('rail'); try { localStorage.setItem('vce_rail', r ? '1' : ''); } catch (e) { /* bỏ qua */ } } } }, icon('menu')),
            h('a', { class: 'sh-brand', href: '#/tong-quan' }, h('img', { src: PUB + 'mark.svg', alt: '' }), h('span', {}, 'VNCyberEye')),
            h('span', { class: 'sh-sub' }, 'Trung tâm giám sát an ninh'),
            h('div', { class: 'sh-r' },
              h('a', { class: 'sh-act', href: '#/huong-dan', title: 'Hướng dẫn', 'aria-label': 'Hướng dẫn' }, icon('help')),
              userBtn),
            h('div', { id: 'sh-menu', class: 'sh-menu', hidden: true, role: 'menu', 'aria-label': 'Tài khoản' },
              h('div', { class: 'sh-who' }, h('span', { class: 'sh-av lg', id: 'sh-av2', 'aria-hidden': 'true', raw: true }),
                h('div', {}, h('b', { id: 'sh-name', raw: true }), h('span', { id: 'sh-role', class: 'muted small' }))),
              h('div', { id: 'sh-links' }),
              h('button', { role: 'menuitem', class: 'sh-out', onclick: logout }, icon('out'), 'Đăng xuất'))),
          h('nav', { class: 'sh-n', 'aria-label': 'Các trang VNCyberEye' }, NAV.map(([g, items]) => h('div', { class: 'sh-g' }, h('div', { class: 'sh-gt' }, g),
            items.map(([p, ic]) => h('a', { href: '#/' + p, 'data-p': p, title: TITLES[p] }, icon(ic), h('span', {}, TITLES[p]))))),
            h('div', { class: 'sh-g' }, h('div', { class: 'sh-gt' }, 'Mở rộng'),
              h('a', { class: 'sh-wz', href: bp('/app/wz-home'), title: 'Wazuh nâng cao: công cụ gốc của Wazuh (cùng phiên đăng nhập)' }, icon('apps'), h('span', {}, 'Wazuh nâng cao')))),
          h('div', { class: 'sh-scrim', onclick: () => $('.vce').classList.remove('nav-open') }),
          h('main', { class: 'sh-m' },
            h('div', { id: 'notice' }),
            h('div', { id: 'crumb', class: 'crumb' }),
            h('header', { class: 'top' },
              h('h1', { id: 'title' }),
              h('div', { class: 'top-r' },
                h('div', { id: 'ranges', class: 'seg', role: 'group', 'aria-label': 'Khoảng thời gian' }),
                h('button', { id: 'reload', class: 'ibtn', title: 'Tải lại', 'aria-label': 'Tải lại', onclick: () => route() }, icon('refresh')))),
            h('p', { id: 'updated', class: 'muted small upd' }),
            h('section', { id: 'view', tabindex: '-1' })),
          h('aside', { id: 'drawer', class: 'drawer', hidden: true, 'aria-modal': 'true', role: 'dialog', 'aria-labelledby': 'd-title', onclick: (e) => { if (e.target.id === 'drawer') close(); } },
            h('div', { class: 'drawer-box' }, h('button', { class: 'close', id: 'd-close', 'aria-label': 'Đóng', onclick: () => close() }, '×'), h('div', { id: 'd-body' }))),
          h('div', { id: 'toast', class: 'toast', role: 'status', hidden: true })));
        document.addEventListener('click', menuAway, true);
      }
      function menuToggle(open, kb) {
        const m = $('#sh-menu'), b = $('#sh-user'); if (!m) return;
        open = open === undefined ? m.hidden : open;
        m.hidden = !open; b.setAttribute('aria-expanded', String(open));
        if (open && kb) { const f = m.querySelector('a,button'); if (f) f.focus(); }   // mở bằng bàn phím: đưa focus vào mục đầu
      }
      const menuAway = (e) => { const m = $('#sh-menu'); if (m && !m.hidden && !e.target.closest('#sh-menu, #sh-user')) menuToggle(false); };
      // chữ viết tắt cho bong bóng tài khoản: "admin" → AD, "Nguyễn Văn An" → NA
      const initials = (u) => { const w = String(u || '?').normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/đ/gi, 'D').split(/[\s._@-]+/).filter(Boolean);
        return (w.length > 1 ? w[0][0] + w[w.length - 1][0] : (w[0] || '?').slice(0, 2)).toUpperCase(); };
      function who() {
        const u = state.me.user, role = state.me.admin ? 'Quản trị viên' : 'Chỉ xem';
        for (const id of ['#sh-av', '#sh-av2']) $(id).textContent = initials(u);
        $('#sh-uname').textContent = u; $('#sh-urole').textContent = role; $('#sh-name').textContent = u; $('#sh-role').textContent = role;
        const link = (to, ic, t) => h('a', { role: 'menuitem', href: '#/' + to, onclick: () => menuToggle(false) }, icon(ic), t);
        put($('#sh-links'), state.me.admin ? [link('nhat-ky/cua-toi', 'log', 'Hoạt động của tôi'), link('cai-dat', 'sliders', 'Cài đặt chung')] : null, link('huong-dan', 'book', 'Hướng dẫn sử dụng'));
      }
      // Đăng xuất qua plugin bảo mật của Wazuh dashboard (xoá phiên ở máy chủ), rồi về trang đăng nhập
      async function logout() {
        let to = CORE.http.basePath.prepend('/app/login');
        try {
          const r = await fetch(CORE.http.basePath.prepend('/auth/logout'), { method: 'POST', credentials: 'same-origin', headers: { 'osd-xsrf': 'true', 'Content-Type': 'application/json' } });
          const j = await r.json().catch(() => ({}));
          if (j && typeof j.redirectURL === 'string' && /^\/(?![\/\\])/.test(j.redirectURL)) to = j.redirectURL;   // chỉ nhận đường dẫn nội bộ (chặn //x và /\x)
        } catch (e) { /* vẫn đưa về trang đăng nhập */ }
        location.href = to;
      }
      function ranges() {
        const seg = $('#ranges'); seg.replaceChildren();
        for (const [k, v] of Object.entries(state.me.ranges)) seg.append(h('button', { class: +k === state.h ? 'on' : '', 'aria-pressed': String(+k === state.h),
          onclick: () => { state.h = +k; localStorage.setItem('soc_h', k); ranges(); route(); } }, v));
      }
      const onKey = (e) => { if (e.key === 'Escape' && $('#sh-menu') && !$('#sh-menu').hidden) { menuToggle(false); $('#sh-user').focus(); return; }
        if (e.key === 'Escape' && $('#drawer')) close(); else if (state.keys && PAGE === 'canh-bao') state.keys(e); };
      async function mount(core, page, el, pub) {
        CORE = core; PAGE = page; PUB = pub; API = core.http.basePath.prepend('/api/vncybereye/');
        shell(el);
        window.addEventListener('hashchange', route); document.addEventListener('keydown', onKey);
        try {
          state.me = state.me || await api('me');
          if (!state.h || !state.me.ranges[state.h]) state.h = +(state.me.settings || {}).default_hours || 24;
          ranges(); notice();
          who();
          await route();
        }
        catch (e) { put($('#view'), h('div', { class: 'banner bad' }, 'Không tải được dữ liệu: ' + e.message)); }
        return () => { clearInterval(state.timer); window.removeEventListener('hashchange', route); document.removeEventListener('keydown', onKey); document.removeEventListener('click', menuAway, true); el.replaceChildren(); };
      }
      window.__VCE = { mount, TITLES };
      const cfg = (k, d) => { const v = state.me && state.me.settings && state.me.settings[k]; return v === undefined || v === null ? d : v; };
      // thông báo chung của quản trị viên (Cài đặt chung) — chỉ là chữ, không HTML
      function notice() {
        const t = cfg('notice', '');
        put($('#notice'), t ? h('div', { class: 'banner ' + (cfg('notice_kind', 'info') === 'warn' ? 'warn' : 'info') + ' notice', role: cfg('notice_kind', 'info') === 'warn' ? 'alert' : 'status' },
          h('b', {}, 'Thông báo: '), raw(t)) : null);
      }
    
      // ---------- điều hướng ----------
      // go('canh-bao', bộ lọc) | go('may/003'): cùng trang → đổi phần #/…; trang khác → chuyển ứng dụng trong Wazuh (không tải lại)
      function go(to, filters) {
        if (filters) state.filters = filters;
        const [p, arg] = to.split('/'), path = arg ? '#/' + arg : '';
        if (p === PAGE) { if (location.hash !== path) location.hash = path; else route(); }
        else CORE.application.navigateToApp('vce-' + p, { path });
      }
      async function route() {
        if (!state.me) return;
        if (!$('#view')) return;
        const p = PAGE, arg = p === 'may' ? (location.hash.replace(/^#\//, '').split('?')[0] || null) : null;
        $('#title').textContent = TITLES[p];
        put($('#crumb'), h('a', { href: '#/tong-quan' }, 'VNCyberEye'), p === 'them-may' || (p === 'may' && arg) ? [h('span', { class: 'sep' }, '/'), h('a', { href: '#/may' }, 'Máy giám sát')] : null, h('span', { class: 'sep' }, '/'));
        for (const a of document.querySelectorAll('.sh-n a')) { const on = a.dataset.p === (p === 'them-may' ? 'may' : p); a.classList.toggle('on', on); if (on) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current'); }
        $('.vce').classList.remove('nav-open');
        CORE.chrome.docTitle.change(TITLES[p]);
        const bc = [{ text: 'VNCyberEye', href: CORE.http.basePath.prepend('/app/vce-tong-quan') }];
        if (p === 'them-may' || arg) bc.push({ text: 'Máy giám sát', href: CORE.http.basePath.prepend('/app/vce-may') });
        CORE.chrome.setBreadcrumbs(bc.concat([{ text: TITLES[p] }]));
        $('#ranges').hidden = NO_RANGE.includes(p);
        clearInterval(state.timer);
        const view = $('#view'), key = p + '/' + (arg || '');
        // tải lại cùng trang (đổi khoảng thời gian, tự làm mới): giữ khung cũ mờ đi, không nháy trắng
        if (view.dataset.key === key && view.childElementCount) view.classList.add('busy');
        else { view.dataset.key = key; view.replaceChildren(h('p', { class: 'muted' }, 'Đang tải…')); }
        const render = p === 'may' && arg ? (v) => agentPage(v, arg)
          : { 'tong-quan': overview, 'canh-bao': alerts, may: agents, 'them-may': addAgent, 'lo-hong': vulns, 'cau-hinh': sca, 'toan-ven-tep': fim, ai, 'he-thong': health, 'huong-dan': guide, 'quy-tac': rulesPage, 'giam-sat': monitorPage, 'nhat-ky': auditPage, 'chinh-sach-ai': aiPolicyPage, 'cai-dat': settingsPage, 'bao-ve': protectPage }[p];
        const every = +cfg('refresh_sec', 30), auto = AUTO.includes(p) && !arg && every > 0;
        const stamp = () => put($('#updated'), auto ? h('span', { class: 'live' + (state.paused ? ' paused' : '') }, state.paused ? 'Đã tạm dừng tự làm mới' : (every % 60 ? `Tự làm mới mỗi ${every} giây` : `Tự làm mới mỗi ${every / 60} phút`)) : null,
          h('span', {}, (auto ? '· ' : '') + 'Cập nhật lúc ' + V.time(Date.now(), false)),
          auto ? h('button', { class: 'link small', onclick: () => { state.paused = !state.paused; stamp(); } }, state.paused ? 'Tiếp tục' : 'Tạm dừng') : null);
        const run = async () => {
          try { await render(view); stamp(); }
          catch (e) { if (e.message !== 'Chưa đăng nhập') view.replaceChildren(h('div', { class: 'banner bad' }, 'Không tải được dữ liệu: ' + e.message)); }
          finally { view.classList.remove('busy'); }
        };
        await run();
        // không làm mới khi đang tạm dừng, đang mở ngăn chi tiết hoặc tab đang ẩn (đỡ tải cho kho dữ liệu)
        if (auto) state.timer = setInterval(() => { if (!state.paused && !(p === 'may' && state.sel && state.sel.size) && $('#drawer') && $('#drawer').hidden && !document.hidden) run(); }, every * 1000);
      }
    
      // ---------- Tổng quan ----------
      // Bố cục theo các SOC thương mại (Splunk ES "Security Posture", Sentinel "Overview", Elastic "Alerts"):
      // 1 tình trạng hệ thống → 2 bốn chỉ số mức độ (so với kỳ trước + xu hướng) → 3 xu hướng chồng theo mức + chuỗi ATT&CK
      // → 4 hàng đợi "Cần xử lý trước" → 5 nguồn / máy / AI. Mọi con số bấm được để lọc trang Cảnh báo.
      const SEVS = [   // thứ tự tăng dần; màu: dải một sắc đỏ cam đậm dần (đã kiểm tra bằng validate_palette --ordinal, sáng + tối)
        { k: 'thap', cls: 'low', name: 'Thấp', hint: 'Mức 0–6 · ghi nhận', min: 0, max: 6 },
        { k: 'tb', cls: 'med', name: 'Trung bình', hint: 'Mức 7–11 · theo dõi', min: 7, max: 11 },
        { k: 'cao', cls: 'high', name: 'Cao', hint: 'Mức 12–14 · xử lý trong ngày', min: 12, max: 14 },
        { k: 'nghiem', cls: 'crit', name: 'Nghiêm trọng', hint: 'Mức 15 · cần xử lý ngay', min: 15, max: 15 },
      ];
      const NS = 'http://www.w3.org/2000/svg';
      const svgEl = (parent, t, a) => { const e = document.createElementNS(NS, t); for (const k in a) e.setAttribute(k, a[k]); if (parent) parent.append(e); return e; };
      const compact = (n) => (n >= 1e6 ? (n / 1e6).toLocaleString('vi-VN', { maximumFractionDigits: 1 }) + ' tr' : n >= 1e4 ? Math.round(n / 1e3).toLocaleString('vi-VN') + ' N' : V.num(n));
      const niceMax = (m) => { if (m <= 4) return 4; const p = Math.pow(10, Math.floor(Math.log10(m))); for (const s of [1, 1.2, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10]) if (s * p >= m) return s * p; return 10 * p; };
    
      // so sánh với kỳ trước: tăng ở mức Trung bình trở lên là xấu (đỏ), giảm là tốt (xanh); mức Thấp chỉ hiện số, không tô màu
      function delta(cur, prev, rangeTxt, judged, prevTotal) {
        let txt, dir = 0;
        if (!prevTotal) return h('div', { class: 'delta', title: `Kho chưa có dữ liệu của ${rangeTxt} liền trước` }, 'Chưa có kỳ trước để so sánh');
        if (!prev && !cur) txt = 'không đổi (0)';
        else if (!prev) { txt = 'mới xuất hiện'; dir = 1; }
        else { const p = Math.round(100 * (cur - prev) / prev); dir = Math.sign(p); txt = p === 0 ? 'không đổi' : (p > 0 ? '▲ ' : '▼ ') + V.num(Math.abs(p)) + '%'; }
        return h('div', { class: 'delta ' + (judged && dir > 0 ? 'up-bad' : judged && dir < 0 ? 'down-good' : ''), title: `Kỳ trước (${rangeTxt} liền trước): ${V.num(prev)}` },
          h('b', {}, txt), ' so với ' + rangeTxt + ' trước đó');
      }
      // đường xu hướng nhỏ trong thẻ: nét mờ, điểm cuối mang màu mức độ
      function spark(vals, cls) {
        const W = 120, H = 28, n = vals.length, max = Math.max(1, ...vals);
        const s = svgEl(null, 'svg', { viewBox: `0 0 ${W} ${H}`, class: 'kspark', preserveAspectRatio: 'none', 'aria-hidden': 'true' });
        if (n < 2) return s;
        const pt = (v, i) => [(i * (W - 4)) / (n - 1) + 2, H - 3 - (v / max) * (H - 6)];
        svgEl(s, 'polyline', { points: vals.map((v, i) => pt(v, i).join(',')).join(' '), class: 'spark-l' });
        const [x, y] = pt(vals[n - 1], n - 1); svgEl(s, 'circle', { cx: x, cy: y, r: 3, class: 'spark-d sv-' + cls });
        return s;
      }
    
      async function overview(view) {
        const [d, ag, hl, vu] = await Promise.all([api('overview?h=' + state.h), api('agents').catch(() => null), api('health').catch(() => null), api('vulns?sum=1').catch(() => null)]);
        const rangeTxt = state.me.ranges[d.hours];
        const s = d.sev, urgent = (s.nghiem || 0) + (s.cao || 0);
        const kpi = (x, i) => h('button', { class: 'card kpi ' + x.cls, onclick: () => go('canh-bao', { min: x.min, max: x.max }), title: 'Xem các cảnh báo mức ' + x.name },
          h('div', { class: 'l' }, h('i', { class: 'sw sv-' + x.cls }), x.name), h('div', { class: 'n' }, V.num(s[x.k])),
          delta(s[x.k] || 0, (d.prev.sev || {})[x.k] || 0, rangeTxt, i > 0, d.prev.total), h('div', { class: 'h' }, x.hint), spark(d.time.map(t => t[3][i]), x.cls));
        const um = +cfg('urgent_min', 10), top = d.rules.filter(r => r.level >= um);   // mặc định 10: gồm cả dò mật khẩu (mức 10) dù Wazuh xếp là Trung bình
        put(view, statusStrip(ag, hl, vu),
          h('div', { class: 'banner mt ' + (urgent ? 'bad' : 'good') }, urgent
            ? `${V.num(urgent)} cảnh báo mức Cao / Nghiêm trọng trong ${rangeTxt} qua. Xử lý theo bảng "Cần xử lý trước" bên dưới.`
            : `Không có cảnh báo mức Cao / Nghiêm trọng trong ${rangeTxt} qua.`),
          h('div', { class: 'grid g4 mt' }, SEVS.slice().reverse().map(x => kpi(x, SEVS.indexOf(x)))),
          h('div', { class: 'grid g21 mt' }, trendCard(d, rangeTxt), killChain(d.tactics)),
          h('div', { class: 'card mt' }, h('h2', {}, h('span', {}, 'Cần xử lý trước ', h('span', { class: 'muted' }, `· mức ${um} trở lên, gộp theo loại, nặng nhất lên đầu`)),
            h('a', { href: '#/canh-bao', class: 'link' }, 'Mở hàng đợi cảnh báo →')),
            top.length ? triage(top) : h('p', { class: 'empty' }, `Không có cảnh báo mức ${um} trở lên trong ${rangeTxt} qua. Hệ thống đang yên.`)),
          h('div', { class: 'grid g3 mt' },
            rankCard('Nguồn gây cảnh báo nhiều nhất', 'Địa chỉ IP', d.sources.map(x => [raw(x.ip), x.n, x.level, () => go('canh-bao', { ip: x.ip, min: 0 })])),
            rankCard('Máy có nhiều cảnh báo', 'Máy', d.agents.map(x => [raw(host(x.name)), x.n, x.level, () => go('canh-bao', { agent: x.name, min: 0 })])),
            h('div', { class: 'card' }, h('h2', {}, 'Kiểm soát AI', h('a', { href: '#/ai', class: 'link' }, 'Chi tiết →')),
              h('div', { class: 'stats' },
                h('div', {}, h('div', { class: 'n' }, V.num(d.ai.n)), h('div', { class: 'muted small' }, 'lần dùng AI cần chú ý')),
                h('div', {}, h('div', { class: 'n' }, V.num(d.ai.blocked)), h('div', { class: 'muted small' }, 'lần đã chặn dữ liệu nhạy cảm'))),
              h('p', { class: 'muted small' }, `Trong ${rangeTxt} qua, qua CyberEye-aiguard Gateway và tiện ích trình duyệt.`))));
      }
    
      // Xu hướng trên Tổng quan: cột chồng theo mức độ; mặc định ẩn mức Thấp (lấn át mọi mức khác)
      function trendCard(d, rangeTxt) {
        const all = localStorage.getItem('soc_trend_all') === '1';
        const seg = h('div', { class: 'seg sm', role: 'group', 'aria-label': 'Mức độ hiển thị' },
          [[false, 'Từ Trung bình'], [true, 'Mọi mức']].map(([v, t]) => h('button', { class: v === all ? 'on' : '', 'aria-pressed': String(v === all),
            onclick: () => { localStorage.setItem('soc_trend_all', v ? '1' : '0'); route(); } }, t)));
        return chartCard('Cảnh báo theo thời gian', d.time.map(r => [r[0], r[3]]), all ? SEVS : SEVS.slice(1), {
          big: V.num(d.total), sub: ` cảnh báo trong ${rangeTxt} qua`, delta: delta(d.total, d.prev.total, rangeTxt, false, d.prev.total),
          tools: seg, note: all ? null : `· ẩn mức Thấp (${V.num(d.sev.thap)})`, cls: 'trend', h: 300 });
      }
      // Thẻ biểu đồ dùng chung: tiêu đề, số chính, chú giải, biểu đồ ↔ bảng số liệu
      // rows: [thời điểm, [giá trị theo từng nhóm]]; series: nhóm từ dưới lên { name, cls } (chỉ số nhóm = vị trí trong mảng giá trị gốc qua .i)
      function chartCard(title, rows, series, o = {}) {
        const body = h('div', { class: 'plot' });
        let tableOn = false;
        const tblBtn = h('button', { class: 'link small', 'aria-pressed': 'false', onclick: () => { tableOn = !tableOn; tblBtn.setAttribute('aria-pressed', String(tableOn)); tblBtn.textContent = tableOn ? 'Biểu đồ' : 'Bảng số liệu'; draw(); } }, 'Bảng số liệu');
        const draw = () => put(body, tableOn ? seriesTable(rows, series) : stackChart(rows, series, o.h, body.clientWidth || o.w));
        fit(body, () => { if (!tableOn) draw(); });
        draw();
        return h('div', { class: 'card ' + (o.cls || '') },
          h('h2', {}, h('span', {}, title), h('span', { class: 'h2r' }, o.tools || null, tblBtn)),
          o.big !== undefined ? h('div', { class: 'sub' }, h('span', { class: 'big' }, o.big), h('span', { class: 'muted' }, o.sub || ''), o.delta || null) : null,
          series.length > 1 ? h('div', { class: 'legend' }, (series[0].i === undefined ? series.slice().reverse() : series).map(x => h('span', {}, h('i', { class: 'sv-' + x.cls }), x.name)), o.note ? h('span', { class: 'muted' }, o.note) : null) : null,
          body);
      }
      // vẽ lại khi khung đổi bề rộng: chữ trục luôn đúng cỡ, chiều cao cố định
      function fit(el, redraw) {
        let w = 0;
        new ResizeObserver(() => { const n = el.clientWidth; if (n && Math.abs(n - w) > 4) { w = n; redraw(n); } }).observe(el);
      }
      const idxOf = (x, j) => (x.i === undefined ? (SEVS.includes(x) ? SEVS.indexOf(x) : j) : x.i);
      // W = bề rộng khung vẽ (đơn vị SVG ≈ px): thẻ rộng toàn trang dùng 1100 để chữ trên trục không bị phóng to
      function stackChart(rows, shown, H = 210, W = 720) {
        const L = 46, T = 8, B = 24, pw = W - L - 4, ph = H - T - B, n = Math.max(1, rows.length);
        const idx = shown.map(idxOf);
        const tot = rows.map(r => idx.reduce((a, i) => a + (r[1][i] || 0), 0));
        const max = niceMax(Math.max(0, ...tot)), y = (v) => T + ph - (v / max) * ph;
        const wrap = h('div', { class: 'chartwrap' });
        const svg = svgEl(null, 'svg', { viewBox: `0 0 ${W} ${H}`, class: 'chart', role: 'img', tabindex: '0',
          'aria-label': 'Biểu đồ cột theo thời gian. Dùng phím mũi tên trái phải để đọc từng mốc, hoặc bấm "Bảng số liệu".' });
        for (const f of [0, 0.5, 1]) {   // lưới mảnh, liền nét
          svgEl(svg, 'line', { x1: L, x2: W - 4, y1: y(max * f), y2: y(max * f), class: f ? 'grid' : 'axis' });
          svgEl(svg, 'text', { x: L - 6, y: y(max * f) + 4, 'text-anchor': 'end', class: 'tick' }).textContent = compact(max * f);
        }
        const bw = pw / n, cw = Math.max(2, Math.min(24, bw - 2));
        const cols = rows.map((r, i) => {
          const g = svgEl(svg, 'g', { class: 'col' }), x = L + i * bw + (bw - cw) / 2;
          let acc = 0;
          const segs = idx.map((k, j) => ({ v: r[1][k] || 0, cls: shown[j].cls })).filter(s => s.v > 0);
          segs.forEach((s, j) => {
            const y0 = y(acc), y1 = y(acc + s.v), top = j === segs.length - 1;
            const hh = Math.max(1, y0 - y1 - (j ? 2 : 0));   // khe 2px màu nền giữa các đoạn
            const rr = top ? Math.min(2, hh, cw / 2) : 0, yy = y0 - (j ? 2 : 0) - hh;
            svgEl(g, 'path', { class: 'sv-' + s.cls, d: `M${x},${yy + hh}V${yy + rr}Q${x},${yy} ${x + rr},${yy}H${x + cw - rr}Q${x + cw},${yy} ${x + cw},${yy + rr}V${yy + hh}Z` });
            acc += s.v;
          });
          return g;
        });
        if (rows.length) {
          const lab = (i, anchor, txt) => svgEl(svg, 'text', { x: L + i * bw + bw / 2, y: H - 6, 'text-anchor': anchor, class: 'tick' }).textContent = txt;
          lab(0, 'start', V.time(rows[0][0], 'short')); if (rows.length > 6) lab(Math.floor(n / 2), 'middle', V.time(rows[Math.floor(n / 2)][0], 'short')); lab(n - 1, 'end', 'bây giờ');
        }
        const cross = svgEl(svg, 'line', { class: 'cross', y1: T, y2: T + ph, x1: 0, x2: 0, visibility: 'hidden' });
        const tip = h('div', { class: 'tip', hidden: true, role: 'status' });
        let cur = -1;
        const show = (i) => {
          if (i < 0 || i >= rows.length) return;
          cur = i; const r = rows[i], cx = L + i * bw + bw / 2;
          cross.setAttribute('x1', cx); cross.setAttribute('x2', cx); cross.setAttribute('visibility', 'visible');
          cols.forEach((c, j) => c.classList.toggle('dim', j !== i));
          put(tip, h('div', { class: 'tt' }, V.time(r[0], 'short')),
            shown.slice().reverse().map((x) => h('div', { class: 'tr' }, h('i', { class: 'key sv-' + x.cls }), h('b', {}, V.num(r[1][idxOf(x, shown.indexOf(x))] || 0)), h('span', {}, x.name))),
            shown.length > 1 ? h('div', { class: 'tr tot' }, h('b', {}, V.num(tot[i])), h('span', {}, 'cộng')) : null);
          tip.hidden = false;
          const px = (cx / W) * 100; tip.style.left = px + '%'; tip.style.transform = px > 60 ? 'translateX(calc(-100% - 12px))' : 'translateX(12px)';
        };
        const hide = () => { cur = -1; tip.hidden = true; cross.setAttribute('visibility', 'hidden'); cols.forEach(c => c.classList.remove('dim')); };
        svg.addEventListener('pointermove', (e) => { const b = svg.getBoundingClientRect(), vx = ((e.clientX - b.left) / b.width) * W; show(Math.min(n - 1, Math.max(0, Math.floor((vx - L) / bw)))); });
        svg.addEventListener('pointerleave', hide); svg.addEventListener('blur', hide);
        svg.addEventListener('keydown', (e) => { if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') { e.preventDefault(); show(cur < 0 ? n - 1 : cur + (e.key === 'ArrowRight' ? 1 : -1)); } if (e.key === 'Escape') hide(); });
        wrap.append(svg, tip);
        return wrap;
      }
      function seriesTable(rows, shown) {
        const cols = shown.slice().reverse(), val = (r, x) => r[1][idxOf(x, shown.indexOf(x))] || 0;
        return h('div', { class: 'tablewrap tt-scroll' }, h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, 'Thời điểm'), cols.map(x => h('th', { class: 'num' }, x.name)), cols.length > 1 ? h('th', { class: 'num' }, 'Cộng') : null)),
          h('tbody', {}, rows.slice().reverse().map(r => h('tr', {}, h('td', { class: 'time' }, V.time(r[0], 'short')),
            cols.map(x => h('td', { class: 'num' }, V.num(val(r, x)))), cols.length > 1 ? h('td', { class: 'num' }, V.num(cols.reduce((a, x) => a + val(r, x), 0))) : null)))));
      }
      // Thanh phân đoạn (một tổng chia phần): khối ≥ 28px in số khi đủ chỗ, chú giải ghi tên + số, bấm được để lọc
      function segBar(parts, label) {
        const tot = parts.reduce((a, p) => a + p.n, 0) || 1;
        const bar = h('div', { class: 'segbar', role: 'img', 'aria-label': label + ': ' + parts.map(p => `${p.name} ${V.num(p.n)}`).join(', ') },
          parts.filter(p => p.n > 0).map(p => h(p.onclick ? 'button' : 'span', { class: 'sv-' + p.cls, style: `flex:${p.n} 1 0`, title: `${p.name}: ${V.num(p.n)} (${Math.round(100 * p.n / tot)}%)`, onclick: p.onclick },
            100 * p.n / tot >= 7 ? V.num(p.n) : '')));
        return h('div', { class: 'segwrap' }, bar, h('div', { class: 'legend' }, parts.map(p => h(p.onclick ? 'button' : 'span', { class: 'lg', onclick: p.onclick },
          h('i', { class: 'sv-' + p.cls }), p.name, ' ', h('b', {}, V.num(p.n))))));
      }
    
      // Chuỗi tấn công: đủ 14 giai đoạn ATT&CK theo thứ tự kẻ tấn công đi; giai đoạn chưa thấy để mờ — nhìn là biết kẻ tấn công đã đi tới đâu
      function killChain(tactics) {
        const by = Object.fromEntries(tactics.map(t => [t.name, t]));
        const max = Math.max(1, ...tactics.map(t => t.n));
        const seen = tactics.filter(t => V.TACTICS[t.name]).length;
        return h('div', { class: 'card' }, h('h2', {}, h('span', {}, 'Chuỗi tấn công ', h('span', { class: 'muted' }, 'MITRE ATT&CK')), h('span', { class: 'muted small' }, `${seen}/14 giai đoạn`)),
          h('ol', { class: 'chain' }, Object.keys(V.TACTICS).map((name, i) => {
            const t = by[name], inner = [h('span', { class: 'ix' }, String(i + 1)), h('span', { class: 't' }, V.tactic(name)),
              h('span', { class: 'track' }, t ? h('i', { style: `width:${Math.max(3, (100 * t.n) / max)}%` }) : null), h('span', { class: 'count' }, t ? V.num(t.n) : '—')];
            return h('li', { class: t ? '' : 'off' }, t ? h('button', { class: 'ln', onclick: () => go('canh-bao', { tactic: name, min: 0 }), title: 'Xem cảnh báo giai đoạn này' }, inner) : h('span', { class: 'ln' }, inner));
          })));
      }
    
      // Hàng đợi ưu tiên: mỗi loại cảnh báo một dòng, đủ để quyết định xử lý gì trước (mức, giai đoạn, máy, số lần, lần cuối)
      function triage(rules) {
        const tac = (r) => { const t = r.mitre && r.mitre.tactic; return t && t.length ? V.tactic([].concat(t)[0]) : '—'; };
        const open = (r) => go('canh-bao', { rule: r.id, min: 0 });
        return h('div', { class: 'tablewrap flat' }, h('table', {},
          h('thead', {}, h('tr', {}, h('th', {}, 'Mức độ'), h('th', {}, 'Cảnh báo'), h('th', {}, 'Giai đoạn'), h('th', {}, 'Máy'), h('th', { class: 'num' }, 'Số lần'), h('th', {}, 'Gần nhất'))),
          h('tbody', {}, rules.map(r => h('tr', { class: 'click', tabindex: 0, onclick: () => open(r), onkeydown: (e) => { if (e.key === 'Enter') open(r); } },
            h('td', {}, lvBadge(r.level)), h('td', { class: 'desc' }, raw(r.desc)), h('td', { class: 'muted nowrap' }, tac(r)),
            h('td', { class: 'nowrap' }, r.hosts > 1 ? V.num(r.hosts) + ' máy' : raw(host(r.agent || ''))), h('td', { class: 'num' }, V.num(r.n)),
            h('td', { class: 'time', title: V.time(r.last) }, r.last ? V.ago(r.last) : ''))))));
      }
    
      // Xếp hạng: thanh ngang một màu, số ở cuối thanh, chấm mức độ nặng nhất của từng dòng
      function rankCard(title, what, rows) {
        const max = Math.max(1, ...rows.map(r => r[1]));
        return h('div', { class: 'card' }, h('h2', {}, title), rows.length ? h('ul', { class: 'rank' }, rows.map(([label, n, lv, click]) => {
          const inner = [h('span', { class: 't' }, h('span', { class: 'tx' }, label), lv !== null && lv !== undefined ? lvBadge(lv) : null),
            h('span', { class: 'track' }, h('i', { style: `width:${Math.max(2, (100 * n) / max)}%` })), h('span', { class: 'count' }, V.num(n))];
          return h('li', {}, click ? h('button', { class: 'ln', onclick: click, title: what ? 'Lọc cảnh báo theo ' + what.toLowerCase() : undefined }, inner) : h('span', { class: 'ln' }, inner));
        })) : h('p', { class: 'empty' }, 'Chưa có dữ liệu.'));
      }
      const listCard = rankCard;
    
      // ---------- Cảnh báo: hàng đợi xử lý (kiểu Sentinel "Incidents" / Elastic "Alerts") ----------
      // Tab trạng thái có số đếm · chọn nhiều dòng để nhận / đóng hàng loạt (quản trị viên) · phím: / tìm, j k di chuyển, x chọn, Enter mở
      const LEVELS = [['0', 'Mọi mức độ'], ['7', 'Từ Trung bình (mức 7+)'], ['10', 'Từ mức 10 (đáng chú ý)'], ['12', 'Từ Cao (mức 12+)'], ['15', 'Chỉ Nghiêm trọng (mức 15)']];
      const FILTER_NAMES = { q: 'Tìm', agent: 'Máy', loc: 'Thiết bị', rule: 'Mã luật', group: 'Nhóm', tactic: 'Giai đoạn', ip: 'IP', max: 'Đến mức' };
      const ST_TABS = [['moi', 'Chưa xử lý'], ['dang', 'Đang xử lý'], ['dong', 'Đã đóng'], ['all', 'Tất cả']];
      const xlBadge = (x) => { x = x || { status: 'moi' };
        return h('span', { class: 'xl ' + x.status, title: x.status === 'dong' && x.conclusion ? 'Kết luận: ' + V.XL_KL[x.conclusion] : undefined },
          V.XL_STATUS[x.status] || x.status, x.status === 'dong' && x.conclusion ? ' · ' + V.XL_KL[x.conclusion].split(' (')[0] : null); };
      async function triageSend(items, change) {
        const r = await api('triage', { method: 'POST', body: JSON.stringify(Object.assign({ items: items.map(a => ({ id: a._id, index: a._index })) }, change)) });
        toast(`Đã cập nhật ${V.num(r.updated)} cảnh báo` + (r.failed ? `, ${V.num(r.failed)} chưa lưu được (thử lại)` : ''));
        return r;
      }
      // chọn kết luận khi đóng (bắt buộc), ghi chú tuỳ chọn
      function closeForm(onDone, count) {
        const kl = h('select', { 'aria-label': 'Kết luận' }, h('option', { value: '' }, 'Chọn kết luận…'), Object.entries(V.XL_KL).map(([k, t]) => h('option', { value: k }, t)));
        const note = h('input', { type: 'text', maxlength: '2000', placeholder: 'Ghi chú (tuỳ chọn): đã kiểm tra gì, vì sao kết luận vậy', 'aria-label': 'Ghi chú khi đóng' });
        const err = h('span', { class: 'err small' });
        return h('div', { class: 'closef' }, kl, note, h('button', { class: 'btn primary', onclick: async (e) => {
          if (!kl.value) { err.textContent = 'Hãy chọn kết luận.'; kl.focus(); return; }
          e.target.disabled = true; try { await onDone({ status: 'dong', conclusion: kl.value, note: note.value.trim() || undefined }); } catch (x) { err.textContent = x.message; e.target.disabled = false; }
        } }, count > 1 ? `Đóng ${V.num(count)} cảnh báo` : 'Đóng cảnh báo'), err);
      }
    
      async function alerts(view) {
        const f = Object.assign({ min: +cfg('alert_min', 7) }, state.filters);   // mức tối thiểu mặc định: Cài đặt chung (mặc định 7 = bỏ mức Thấp)
        const st = () => localStorage.getItem('soc_st') || 'moi';
        const admin = state.me.admin;
        const params = () => { const p = new URLSearchParams({ h: state.h, st: st() }); for (const [k, v] of Object.entries(f)) if (v !== undefined && v !== '') p.set(k, v); return p; };
        const search = h('input', { type: 'search', placeholder: 'Tìm theo mô tả, IP, tên máy, người dùng…  (phím /)', value: f.q || '', 'aria-label': 'Tìm kiếm cảnh báo' });
        const lv = h('select', { 'aria-label': 'Mức độ tối thiểu' }, LEVELS.map(([v, t]) => h('option', { value: v, selected: String(f.min) === v }, t)));
        const tbody = h('tbody');
        const info = h('p', { class: 'muted small' });
        const more = h('div', { class: 'more' });
        const chips = h('div', { class: 'chips' });
        const tabs = h('div', { class: 'tabs', role: 'tablist', 'aria-label': 'Trạng thái xử lý' });
        const bulk = h('div', { class: 'bulk', hidden: true, role: 'region', 'aria-label': 'Xử lý hàng loạt' });
        const chartBox = h('div', { class: 'qchart' });   // biểu đồ của đúng tập đang xem (bộ lọc + tab trạng thái)
        const all = h('input', { type: 'checkbox', 'aria-label': 'Chọn mọi cảnh báo đang hiện' });
        const sel = new Map();   // _id → cảnh báo đã chọn
        let rows = [];
        const apply = () => { f.q = search.value.trim(); f.min = lv.value; state.filters = Object.assign({}, f); load(); };
        search.addEventListener('keydown', e => { if (e.key === 'Enter') apply(); });
        lv.addEventListener('change', apply);
        function drawChips() {
          chips.replaceChildren();
          for (const k of Object.keys(FILTER_NAMES)) if (f[k] !== undefined && f[k] !== '' && k !== 'q')
            chips.append(h('button', { class: 'chip', title: 'Bỏ lọc', onclick: () => { delete f[k]; state.filters = Object.assign({}, f); load(); } }, FILTER_NAMES[k] + ': ', k === 'tactic' ? V.tactic(f[k]) : raw(f[k]), ' ×'));
        }
        function drawTabs(c) {
          put(tabs, ST_TABS.map(([k, t]) => h('button', { role: 'tab', class: st() === k ? 'on' : '', 'aria-selected': String(st() === k),
            onclick: () => { localStorage.setItem('soc_st', k); load(); } }, t, c ? h('span', { class: 'cnt' }, V.num(c[k])) : null)));
        }
        async function act(change) {
          try { await triageSend([...sel.values()], change); sel.clear(); await load(); }
          catch (e) { toast('Không cập nhật được: ' + e.message); }
        }
        function drawBulk() {
          bulk.hidden = !sel.size;
          all.checked = rows.length > 0 && rows.every(a => sel.has(a._id)); all.indeterminate = sel.size > 0 && !all.checked;
          if (!sel.size) return;
          let closing = null;
          const box = h('div', { class: 'bulk-r' },
            h('b', {}, `Đã chọn ${V.num(sel.size)}`),
            h('button', { class: 'btn', onclick: () => act({ status: 'dang', assign: 'me' }) }, 'Nhận xử lý'),
            h('button', { class: 'btn', onclick: () => { closing = closing ? (closing.remove(), null) : closeForm(act, sel.size); if (closing) bulk.append(closing); } }, 'Đóng…'),
            h('button', { class: 'btn', onclick: () => act({ status: 'moi', assign: 'none' }) }, 'Mở lại'),
            h('button', { class: 'link', onclick: () => { sel.clear(); tbody.querySelectorAll('input[type=checkbox]').forEach(c => { c.checked = false; }); drawBulk(); } }, 'Bỏ chọn'));
          put(bulk, box);
        }
        all.addEventListener('change', () => { for (const a of rows) all.checked ? sel.set(a._id, a) : sel.delete(a._id); tbody.querySelectorAll('input[type=checkbox]').forEach(c => { c.checked = all.checked; }); drawBulk(); });
        async function load(after) {
          drawChips();
          const p = params(); if (after) p.set('after', after);
          const d = await api('alerts?' + p);
          if (!after) { tbody.replaceChildren(); rows = []; sel.clear(); }
          drawTabs(d.counts);
          if (!after) put(chartBox, d.time ? chartCard('Phân bố theo thời gian', d.time, SEVS.filter(x => x.max >= +(f.min || 0) && x.min <= +(f.max === undefined ? 15 : f.max)),
            { h: 150, w: 1180, cls: 'compact', big: V.num(d.total), sub: ' cảnh báo khớp bộ lọc' }) : null);
          info.replaceChildren(d.total ? `${V.num(d.total)} cảnh báo trong ${state.me.ranges[state.h]} qua. Bấm một dòng để xem giải thích, cách xử lý và cập nhật trạng thái.` : '',
            d.xl ? '' : h('span', { class: 'warn-t' }, ' Chưa đọc được trạng thái xử lý (tài khoản thiếu quyền đọc vncybereye-xu-ly): mọi cảnh báo hiện là "Mới".'));
          const cols = admin ? 7 : 6;
          if (!d.total) tbody.append(h('tr', {}, h('td', { colspan: cols, class: 'empty' }, st() === 'moi' ? 'Không còn cảnh báo nào chưa xử lý khớp bộ lọc. 👍' : 'Không có cảnh báo nào khớp bộ lọc.')));
          for (const a of d.items) {
            rows.push(a);
            const cb = admin ? h('input', { type: 'checkbox', 'aria-label': 'Chọn cảnh báo này', onclick: (e) => e.stopPropagation(),
              onchange: (e) => { e.target.checked ? sel.set(a._id, a) : sel.delete(a._id); drawBulk(); } }) : null;
            tbody.append(h('tr', { class: 'click', tabindex: 0, onclick: () => detail(a, () => load()), onkeydown: e => { if (e.key === 'Enter') detail(a, () => load()); } },
              admin ? h('td', { class: 'cb' }, cb) : null,
              h('td', { class: 'time' }, V.time(a.timestamp)), h('td', {}, lvBadge(a.rule.level)), h('td', { class: 'desc' }, raw(a.rule.description)),
              h('td', { class: 'nowrap' }, raw(a.agent && host(a.agent.name))), h('td', { class: 'nowrap' }, raw(srcOf(a))),
              h('td', { class: 'nowrap' }, xlBadge(a.xl), a.xl && a.xl.assignee ? h('span', { class: 'muted small' }, ' · ', raw(a.xl.assignee)) : null)));
          }
          more.replaceChildren(d.next ? h('button', { class: 'btn', onclick: () => load(d.next) }, 'Xem thêm 50 cảnh báo') : '');
          drawBulk();
        }
        // phím tắt kiểu hàng đợi SOC (không bắt phím khi đang gõ chữ)
        state.keys = (e) => {
          const typing = /^(INPUT|SELECT|TEXTAREA)$/.test((e.target || {}).tagName || '');
          if (e.key === '/' && !typing) { e.preventDefault(); search.focus(); return; }
          if (typing || e.metaKey || e.ctrlKey || e.altKey || !$('#drawer').hidden) return;
          const trs = [...tbody.querySelectorAll('tr.click')], i = trs.indexOf(document.activeElement);
          if (e.key === 'j' || e.key === 'k') { e.preventDefault(); const n = trs[Math.max(0, Math.min(trs.length - 1, i < 0 ? 0 : i + (e.key === 'j' ? 1 : -1)))]; if (n) n.focus(); }
          if (e.key === 'x' && i >= 0) { const c = trs[i].querySelector('input[type=checkbox]'); if (c) { c.checked = !c.checked; c.dispatchEvent(new Event('change')); } }
        };
        put(view, h('div', { class: 'filters' }, search, lv, h('button', { class: 'btn primary', onclick: apply }, 'Lọc'),
          h('button', { class: 'btn', onclick: () => { state.filters = {}; go('canh-bao', {}); } }, 'Xoá bộ lọc')),
          tabs, chartBox, chips, info, bulk,
          h('div', { class: 'tablewrap' }, h('table', {}, h('thead', {}, h('tr', {}, admin ? h('th', { class: 'cb' }, all) : null,
            h('th', {}, 'Thời gian'), h('th', {}, 'Mức độ'), h('th', {}, 'Mô tả'), h('th', {}, 'Máy'), h('th', {}, 'Nguồn'), h('th', {}, 'Xử lý'))), tbody)),
          more, h('p', { class: 'muted small keys' }, 'Phím tắt: ', h('kbd', {}, '/'), ' tìm · ', h('kbd', {}, 'j'), ' ', h('kbd', {}, 'k'), ' xuống / lên · ',
            h('kbd', {}, 'Enter'), ' mở', admin ? [' · ', h('kbd', {}, 'x'), ' chọn'] : null));
        await load();
      }
      const get = (o, p) => p.split('.').reduce((x, k) => (x === null || x === undefined ? undefined : x[k]), o);
      const srcOf = (a) => get(a, 'data.srcip') || get(a, 'data.src_ip') || get(a, 'data.id_orig_h') || get(a, 'data.aiguard.gateway.user') || '';
    
      // Mục "Xử lý" trong ngăn chi tiết: trạng thái, người phụ trách, kết luận, ghi chú + nhật ký ai làm gì lúc nào
      async function triageBox(a, onChange) {
        const box = h('div', { class: 'xl-box' }, h('p', { class: 'muted small' }, 'Đang tải trạng thái xử lý…'));
        const draw = async () => {
          let t; try { t = await api('triage?id=' + encodeURIComponent(a._id)); }
          catch (e) { put(box, h('p', { class: 'muted small' }, 'Không đọc được trạng thái xử lý: ' + e.message)); return; }
          const send = async (change) => { await triageSend([a], change); await draw(); if (onChange) onChange(); };
          const safe = (change) => send(change).catch(e => toast('Không cập nhật được: ' + e.message));
          const note = h('textarea', { rows: '2', maxlength: '2000', placeholder: 'Ghi chú điều tra: đã kiểm tra gì, liên hệ ai, kết quả…', 'aria-label': 'Ghi chú điều tra' });
          const acts = !t.admin ? h('p', { class: 'muted small' }, 'Chỉ quản trị viên cập nhật được trạng thái xử lý.') : h('div', { class: 'xl-acts' },
            t.status === 'moi' ? h('button', { class: 'btn primary', onclick: () => safe({ status: 'dang', assign: 'me' }) }, 'Nhận xử lý') : null,
            t.status !== 'dong' ? h('button', { class: 'btn', onclick: (e) => { e.target.replaceWith(closeForm((c) => send(c), 1)); } }, 'Đóng…') : null,
            t.status !== 'moi' ? h('button', { class: 'btn', onclick: () => safe({ status: 'moi', assign: 'none' }) }, 'Mở lại') : null,
            t.status === 'dang' && t.assignee !== state.me.user ? h('button', { class: 'btn', onclick: () => safe({ assign: 'me' }) }, 'Giao cho tôi') : null);
          const hist = (t.history || []).slice().reverse();
          put(box, h('div', { class: 'xl-head' }, h('h3', {}, 'Xử lý'), xlBadge(t),
              t.assignee ? h('span', { class: 'muted small' }, 'Người phụ trách: ', raw(t.assignee)) : h('span', { class: 'muted small' }, 'Chưa có người phụ trách')),
            acts,
            t.admin ? h('div', { class: 'xl-note' }, note, h('button', { class: 'btn', onclick: () => { if (note.value.trim()) safe({ note: note.value.trim() }); else note.focus(); } }, 'Thêm ghi chú')) : null,
            hist.length ? h('ol', { class: 'xl-hist' }, hist.map(ev => h('li', {},
              h('span', { class: 'muted small' }, V.time(ev.at), ' · ', raw(ev.by)), ' ',
              ev.status ? h('b', {}, ev.status === 'dong' ? 'Đóng — ' + V.XL_KL[ev.conclusion] : ev.status === 'dang' ? 'Nhận xử lý' : 'Mở lại') : null,
              ev.assignee !== undefined && !ev.status ? h('b', {}, ev.assignee ? 'Giao cho ' : 'Bỏ người phụ trách', ev.assignee ? raw(ev.assignee) : null) : null,
              ev.note ? h('div', { class: 'xl-n' }, raw(ev.note)) : null))) : h('p', { class: 'muted small' }, 'Chưa có ai xử lý cảnh báo này.'));
        };
        draw();
        return box;
      }
    
      // ---------- Chi tiết ----------
      async function detail(a0, onChange) {
        const box = $('#d-body'); box.replaceChildren(h('p', { class: 'muted' }, 'Đang tải…'));
        openDrawer();
        let a; try { a = await api(`alert?id=${encodeURIComponent(a0._id)}&index=${encodeURIComponent(a0._index)}`); } catch (e) { box.replaceChildren(h('p', { class: 'err' }, e.message)); return; }
        const pb = V.playbook(a), sev = V.severity(a.rule.level);
        const kv = h('dl', { class: 'kv' });
        for (const [f, label] of V.FIELDS) { const v = get(a, f); if (v !== undefined && v !== '' && !(Array.isArray(v) && !v.length)) kv.append(h('dt', {}, label), h('dd', {}, raw(V.value(f, v)))); }
        const m = a.rule.mitre || {};
        const ip = srcOf(a);
        put(box,
          h('h2', { id: 'd-title' }, raw(a.rule.description)),
          h('p', {}, lvBadge(a.rule.level), ' ', h('span', { class: 'muted' }, `${sev.hint} · ${V.time(a.timestamp)} (${V.ago(a.timestamp)})`)),
          await triageBox(a, onChange),
          h('div', { class: 'explain' }, h('h3', {}, 'Điều này nghĩa là gì?'), h('p', { style: 'margin:0' }, h('b', {}, pb.title + '. '), pb.what),
            h('h3', { style: 'margin-top:12px' }, 'Nên làm gì?'), h('ol', {}, pb.todo.map(t => h('li', {}, t)))),
          m.id && m.id.length ? h('div', {}, h('h3', {}, 'Theo MITRE ATT&CK'), h('ul', {}, m.id.map((id, i) => h('li', {},
            (m.tactic && m.tactic[i] ? V.tactic(m.tactic[i]) + ': ' : ''), V.technique(id), ' ', h('a', { href: 'https://attack.mitre.org/techniques/' + id.replace('.', '/') + '/', target: '_blank', rel: 'noopener' }, '(' + id + ')'))))) : null,
          h('div', { class: 'actions' },
            ip ? h('button', { class: 'btn', onclick: () => { close(); go('canh-bao', { ip: get(a, 'data.aiguard.gateway.user') === ip ? undefined : ip, q: get(a, 'data.aiguard.gateway.user') === ip ? ip : undefined, min: 0 }); } }, 'Mọi cảnh báo từ nguồn này') : null,
            h('button', { class: 'btn', onclick: () => { close(); go('canh-bao', { rule: a.rule.id, min: 0 }); } }, 'Mọi cảnh báo cùng loại'),
            a.agent && a.agent.name ? h('button', { class: 'btn', onclick: () => { close(); go('canh-bao', { agent: a.agent.name, min: 0 }); } }, 'Mọi cảnh báo trên máy này') : null),
          h('h3', {}, 'Thông tin chính'), kv,
          h('details', {}, h('summary', {}, 'Bản ghi gốc (dành cho kỹ thuật viên)'),
            a.full_log ? h('pre', { raw: true }, a.full_log) : null, h('pre', { raw: true }, JSON.stringify(a, null, 2))));
      }
      function close() { $('#drawer').hidden = true; }
      // ngăn chi tiết mở ngay dưới thanh tiêu đề của Wazuh (thanh đó nằm ở lớp trên, sẽ che mất tiêu đề ngăn)
      function openDrawer() {
        const hd = [...document.querySelectorAll('.euiHeader, .sh-h')].map(e => e.getBoundingClientRect().bottom).filter(x => x > 0);
        $('#drawer').style.top = (hd.length ? Math.max(...hd) : 0) + 'px';
        $('#drawer').hidden = false; $('#d-close').focus();
      }
    
      // ---------- Máy giám sát ----------
      // đưa / gỡ nhiều máy khỏi một nhóm; trả câu tóm tắt cho người dùng
      async function groupMembers(g, ids, on) {
        const r = await api('group', { method: 'POST', body: JSON.stringify({ name: g, agents: ids, member: on }) });
        const parts = [];
        if (r.done.length) parts.push(`${on ? 'Đã đưa' : 'Đã gỡ'} ${r.done.length} máy ${on ? 'vào' : 'khỏi'} nhóm ${g}.`);
        if (r.already.length) parts.push(`${r.already.length} máy đã có trong nhóm từ trước.`);
        if (r.failed.length) parts.push(`${r.failed.length} máy không làm được: ` + r.failed.map(x => x.id).join(', ') + '.');
        return { r, text: parts.join(' ') || 'Không có thay đổi.' };
      }
      async function agents(view) {
        const d = await api('agents');
        const gl = d.live ? await api('groups').catch(() => null) : null;   // Wazuh API hỏng (đang dùng bản chụp) → không gọi thêm
        const admin = state.me.admin, groups = gl ? gl.items.map(g => g.name) : [];
        const sel = state.sel || (state.sel = new Set());
        for (const id of [...sel]) if (!d.items.some(x => x.id === id)) sel.delete(id);
        const gf = state.agf && groups.includes(state.agf) ? state.agf : '';
        const rows = gf ? d.items.filter(x => (x.group || []).includes(gf)) : d.items;
        const on = d.items.filter(x => x.status === 'active').length;
        const res = h('div', { role: 'status' });
        const gsel = h('select', { 'aria-label': 'Nhóm đích' }, groups.map(g => h('option', { value: g, selected: g === (state.agTo || groups.find(x => x !== 'default')) }, g)));
        const bar = h('div', { class: 'selbar' });
        const drawBar = () => put(bar, sel.size ? [h('b', {}, `Đã chọn ${sel.size} máy`), gsel,
          h('button', { class: 'btn primary', onclick: () => act(true) }, 'Đưa vào nhóm'),
          h('button', { class: 'btn', onclick: () => act(false) }, 'Gỡ khỏi nhóm'),
          h('button', { class: 'link', onclick: () => { sel.clear(); route(); } }, 'Bỏ chọn')]
          : h('span', { class: 'muted small' }, 'Đánh dấu các máy để đưa vào hoặc gỡ khỏi một nhóm cùng lúc. Máy nhận cấu hình giám sát của mọi nhóm nó thuộc về.'));
        const act = async (add) => {
          const g = gsel.value; state.agTo = g;
          if (!add && g === 'default') { put(res, h('div', { class: 'banner warn', role: 'alert' }, ['Không gỡ máy khỏi nhóm ', h('code', {}, 'default'), ': mọi máy luôn nhận cấu hình chung.'])); return; }
          for (const b of bar.querySelectorAll('button')) b.disabled = true;
          try { const { r, text } = await groupMembers(g, [...sel], add); sel.clear(); toast(text); await route();
            if (r.failed.length) put($('#ag-res'), h('div', { class: 'banner warn', role: 'alert' }, h('span', {}, text, ' ', r.failed.map(x => `${x.id}: ${x.why}`).join('; ')))); }
          catch (e) { put(res, h('div', { class: 'banner warn', role: 'alert' }, e.message)); for (const b of bar.querySelectorAll('button')) b.disabled = false; }
        };
        const ck = (x) => h('input', { type: 'checkbox', 'aria-label': 'Chọn máy ' + x.name, checked: sel.has(x.id), onclick: (e) => e.stopPropagation(),
          onchange: (e) => { if (e.target.checked) sel.add(x.id); else sel.delete(x.id); drawBar(); allBox.checked = rows.length && rows.every(r => sel.has(r.id)); } });
        const allBox = h('input', { type: 'checkbox', 'aria-label': 'Chọn tất cả máy đang hiện', checked: rows.length > 0 && rows.every(r => sel.has(r.id)),
          onchange: (e) => { for (const r of rows) if (e.target.checked) sel.add(r.id); else sel.delete(r.id); route(); } });
        drawBar();
        put(view,
          h('div', { class: 'banner ' + (on === d.items.length ? 'good' : 'bad') }, h('span', {}, `${on}/${d.items.length} máy đang gửi dữ liệu về hệ thống` + (d.live ? '.' : ` (bản chụp lúc ${V.time(d.at, 'short')}).`)
            + (on === d.items.length ? '' : ' Máy mất kết nối sẽ không được giám sát — kiểm tra máy đó còn bật và còn mạng.')),
            h('a', { class: 'btn primary', href: '#/them-may' }, icon('plus'), 'Thêm máy')),
          h('div', { class: 'card mt' }, h('h2', {}, 'Trạng thái kết nối'), segBar([['active', 'ok'], ['disconnected', 'bad'], ['never_connected', 'warn'], ['pending', 'na']].map(([k, cls]) => ({
            name: V.agentStatus(k)[0], cls, n: d.items.filter(x => x.status === k).length })), 'Máy theo trạng thái')),
          groups.length > 1 ? h('div', { class: 'filters mt' }, h('select', { 'aria-label': 'Lọc theo nhóm', onchange: (e) => { state.agf = e.target.value; route(); } },
            h('option', { value: '' }, 'Mọi nhóm'), groups.map(g => h('option', { value: g, selected: g === gf }, 'Nhóm ' + g))),
            gf ? h('span', { class: 'muted small' }, `${rows.length}/${d.items.length} máy`) : null) : null,
          admin && d.live ? bar : null, res, h('div', { id: 'ag-res' }),
          h('div', { class: 'tablewrap', style: 'margin-top:8px' }, h('table', {},
            h('thead', {}, h('tr', {}, admin && d.live ? h('th', { class: 'ck' }, allBox) : null, ['Mã', 'Tên máy', 'Địa chỉ IP', 'Hệ điều hành', 'Nhóm', 'Trạng thái', 'Liên lạc gần nhất', 'Cảnh báo 24 giờ'].map(t => h('th', {}, t)))),
            h('tbody', {}, rows.length ? rows.map(x => { const [st, cls] = V.agentStatus(x.status);
              return h('tr', { class: 'click' + (sel.has(x.id) ? ' on' : ''), tabindex: 0, onclick: () => go('may/' + x.id), onkeydown: (e) => { if (e.key === 'Enter' && e.target === e.currentTarget) go('may/' + x.id); }, title: 'Xem chi tiết máy' },
                admin && d.live ? h('td', { class: 'ck', raw: true }, ck(x)) : null,   // raw: nhãn có tên máy (dữ liệu gốc)
                h('td', {}, raw(x.id)), h('td', {}, h('b', {}, raw(x.name))), h('td', {}, raw(x.ip)),
                h('td', {}, raw([x.os && x.os.name, x.os && x.os.version].filter(Boolean).join(' '))),
                h('td', {}, (x.group || []).filter(g => g !== 'default').map(g => h('span', { class: 'tag', raw: true }, g)), (x.group || []).length <= 1 ? h('span', { class: 'muted' }, 'chỉ ', h('code', {}, 'default')) : null),
                h('td', {}, h('span', { class: 'st ' + cls }, st)),
                h('td', {}, x.lastKeepAlive ? V.ago(x.lastKeepAlive) : '—'),
                h('td', {}, V.num(x.alerts24), x.high24 ? h('span', { class: 'lv high', style: 'margin-left:6px' }, V.num(x.high24) + ' mức Cao trở lên') : null)); })
              : h('tr', {}, h('td', { colspan: 9, class: 'empty' }, gf ? 'Nhóm này chưa có máy nào.' : 'Chưa có máy nào đăng ký.'))))),
          h('p', { class: 'muted small' }, (d.live ? 'Trạng thái lấy trực tiếp từ Wazuh, tự làm mới mỗi 30 giây. '
            : 'Chưa đọc được trạng thái trực tiếp nên đang dùng bản chụp 15 phút/lần — có thể chậm tới 15 phút. ') + 'Bấm vào một máy để xem chi tiết: cảnh báo, lỗ hổng, cấu hình an toàn.'));
      }
    
      // ---------- Bảo vệ hệ thống (gói bảo vệ) ----------
      // Một gói = nhóm Wazuh có cấu hình đóng sẵn (vncybereye/packs) + luật phát hiện + (nếu cần) một lệnh chạy trên máy.
      // "Đã cài" chỉ hiện khi máy THẬT SỰ gửi tín hiệu xác nhận về (luật 10079x / nhịp CyberEye-aiguard), không suy từ việc vào nhóm.
      const PK_ST = { 'da-cai': ['Đã cài', 'on'], 'ngoai-nhom': ['Có tín hiệu, chưa vào gói', 'wait'], nen: ['Chưa bật', ''], 'khong-hop': ['Không áp dụng', ''] };
      const tick = (s) => String(s).split('`').map((t, i) => (i % 2 ? h('code', {}, t) : t));
      const pkWait = (p) => (p.host === 'aiguard' ? 'Chờ cài CyberEye-aiguard trên máy' : p.host === 'windows' ? 'Chờ chạy tệp cài trên máy' : p.host ? 'Chờ chạy lệnh trên máy' : 'Chờ máy nhận cấu hình');
      const winSetup = (id) => { state.addPre = { os: 'win', packs: [id] }; go('them-may'); };   // Windows: một tệp .cmd vừa cài agent vừa bật gói
      function copyBox(text, label) {
        return h('div', { class: 'cmd' }, h('pre', { raw: true }, text),
          h('button', { class: 'ibtn', title: 'Sao chép', 'aria-label': label || 'Sao chép lệnh', onclick: () => navigator.clipboard.writeText(text).then(() => toast('Đã sao chép lệnh.'), () => toast('Trình duyệt không cho sao chép; hãy bôi đen để sao chép.')) }, icon('copy')));
      }
      // lệnh dán một lần vào máy: ghi script ra /tmp rồi chạy với các gói đã chọn (nội dung script hiện đầy đủ để người quản trị đọc trước)
      const setupCmd = (script, ids) => `cat > /tmp/vncybereye-setup.sh <<'VNCYBEREYE'\n${script.replace(/\s+$/, '')}\nVNCYBEREYE\nsudo sh /tmp/vncybereye-setup.sh ${ids.join(' ')}`;
      function hostDrawer(d, pre, note) {
        const box = $('#d-body'); openDrawer();
        const host = d.packs.filter(p => p.ready && p.host === true), on = new Set(pre ? [pre] : host.map(p => p.id));
        const out = h('div');
        const draw = () => put(out, on.size ? copyBox(setupCmd(d.script, host.filter(p => on.has(p.id)).map(p => p.id)), 'Sao chép lệnh cài trên máy')
          : h('p', { class: 'muted' }, 'Chọn ít nhất một gói.'));
        put(box, h('h2', { id: 'd-title' }, 'Lệnh cài trên máy'),
          note ? h('div', { class: 'banner good', role: 'status' }, note) : null,
          h('p', {}, 'Dán vào cửa sổ dòng lệnh của máy cần bảo vệ (Linux, tài khoản có quyền ', h('code', {}, 'sudo'), '). Làm sau khi đã thêm máy vào gói ở trang này.'),
          h('fieldset', { class: 'ckset' }, h('legend', {}, 'Gói'), h('div', { class: 'ckgrid' }, host.map(p => h('label', { class: 'ckl' },
            h('input', { type: 'checkbox', checked: on.has(p.id), onchange: (e) => { if (e.target.checked) on.add(p.id); else on.delete(p.id); draw(); } }), ' ', p.title)))),
          out,
          h('h3', { class: 'mt' }, 'Lệnh này làm gì?'),
          h('ol', {}, h('li', {}, 'Cài ', h('code', {}, 'auditd'), ' (bộ ghi nhận hoạt động có sẵn của Linux) nếu máy chưa có.'),
            h('li', {}, 'Ghi luật ghi nhận vào ', h('code', {}, '/etc/audit/rules.d/60-vncybereye.rules'), ' rồi nạp. Không đụng luật khác đang có trên máy.'),
            h('li', {}, 'Nếu vừa cài mới ', h('code', {}, 'auditd'), ': khởi động lại Wazuh agent (vài giây) để agent bắt đầu đọc nhật ký mới.'),
            h('li', {}, 'Gửi một dòng xác nhận qua chính nhật ký đó: trang này chuyển máy sang "Đã cài" khi dòng xác nhận về tới máy chủ.')),
          h('p', { class: 'muted small' }, 'Không gửi dữ liệu đi đâu ngoài đường nhật ký của Wazuh agent. Chạy lại nhiều lần không sao. Gỡ: ', h('code', {}, 'sudo sh /tmp/vncybereye-setup.sh --go'), '.'),
          h('details', {}, h('summary', {}, 'Xem toàn bộ nội dung script'), h('pre', { raw: true }, d.script)));
        draw();
      }
      function membersDrawer(d, p) {
        const box = $('#d-body'); openDrawer();
        const rows = d.rows.filter(r => r.cells[p.id].state !== 'khong-hop');
        const sel = new Set(), res = h('div', { role: 'status' });
        const send = async (member, overwrite) => {
          if (!sel.size) { put(res, h('div', { class: 'banner warn', role: 'alert' }, 'Chưa chọn máy nào.')); return; }
          for (const b of box.querySelectorAll('button.act')) b.disabled = true;
          try {
            const r = await api('pack', { method: 'POST', body: JSON.stringify({ id: p.id, agents: [...sel], member, overwrite: !!overwrite }) });
            const parts = [];
            if (r.done && r.done.length) parts.push(`${member ? 'Đã thêm' : 'Đã gỡ'} ${r.done.length} máy.`);
            if (r.already && r.already.length) parts.push(`${r.already.length} máy đã có trong gói từ trước.`);
            if (r.failed && r.failed.length) parts.push(`${r.failed.length} máy không làm được: ` + r.failed.map(x => `${x.id} (${x.why})`).join(', ') + '.');
            toast(parts.join(' ') || 'Không có thay đổi.');
            await route();
            // gói cần phần trên máy → mở ngay bước tiếp theo (lệnh cài), còn lại đóng ngăn
            if (member && p.host === true) hostDrawer(await api('packs'), p.id, (parts.join(' ') + ' Bước tiếp theo: chạy lệnh dưới đây trên từng máy vừa thêm.').trim());
            else if (member && p.host === 'windows') put(box, h('h2', { id: 'd-title' }, 'Bước tiếp theo'), h('div', { class: 'banner good', role: 'status' }, parts.join(' ')),
              h('p', {}, 'Trên từng máy vừa thêm: chạy tệp cài cho Windows (bấm đúp, chọn ', h('code', {}, 'Yes'), '). Máy đã có agent thì tệp chỉ bật gói, không cài lại.'),
              h('div', { class: 'actions' }, h('button', { class: 'btn primary', onclick: () => { close(); winSetup(p.id); } }, 'Lấy tệp cài cho Windows')));
            else close();
          } catch (e) {
            if (e.status === 409) put(res, h('div', { class: 'banner warn', role: 'alert' }, h('span', {}, e.message, ' '),
              h('button', { class: 'btn act', onclick: () => send(member, true) }, 'Thay bằng bản của gói và tiếp tục')));
            else put(res, h('div', { class: 'banner warn', role: 'alert' }, e.message));
            for (const b of box.querySelectorAll('button.act')) b.disabled = false;
          }
        };
        put(box, h('h2', { id: 'd-title' }, 'Máy trong gói ', p.title),
          h('p', { class: 'muted' }, 'Máy được thêm sẽ nhận cấu hình giám sát của gói trong vài phút. Máy không hợp hệ điều hành của gói không hiện ở đây.'),
          rows.length ? h('div', { class: 'tablewrap' }, h('table', {}, h('thead', {}, h('tr', {}, h('th', { class: 'ck' }, ''), ['Tên máy', 'Hệ điều hành', 'Trạng thái'].map(t => h('th', {}, t)))),
            h('tbody', {}, rows.map(r => { const c = r.cells[p.id];
              return h('tr', {}, h('td', { class: 'ck', raw: true }, h('input', { type: 'checkbox', 'aria-label': 'Chọn máy ' + r.name, onchange: (e) => { if (e.target.checked) sel.add(r.id); else sel.delete(r.id); } })),
                h('td', {}, h('b', {}, raw(r.name)), ' ', h('span', { class: 'muted small', raw: true }, r.id)), h('td', {}, raw(r.os || '—')),
                h('td', {}, c.member ? h('span', { class: 'st ' + (c.state === 'da-cai' ? 'on' : 'wait') }, c.state === 'da-cai' ? 'Trong gói, đã cài' : 'Trong gói, ' + pkWait(p).toLowerCase()) : h('span', { class: 'muted' }, 'Chưa trong gói'))); }))))
            : h('p', { class: 'muted' }, 'Chưa có máy nào hợp với gói này. Thêm máy ở trang Máy giám sát trước.'),
          res,
          rows.length ? h('div', { class: 'actions' }, h('button', { class: 'btn primary act', onclick: () => send(true) }, 'Thêm các máy đã chọn vào gói'),
            h('button', { class: 'btn act', onclick: () => send(false) }, 'Gỡ các máy đã chọn khỏi gói')) : null);
      }
      // ---------- Thiết bị mạng: syslog gửi THẲNG về máy chủ, không cài gì lên thiết bị ----------
      // Bộ nhận syslog bật bằng SYSLOG_ALLOWED_IPS trong .env (wazuh/manager_conf.py). Thiết bị "đang gửi" = có cảnh báo từ IP đó trong 30 ngày;
      // "đã gửi dòng thử" = luật 100793 (dòng có chữ vncybereye-test). Thiết bị chỉ gửi dòng bình thường, chưa có luật riêng: ghi 1 cảnh báo / 100 dòng.
      const DEV_TEST = 'vncybereye-test';
      const DEV_HOWTO = [
        ['Cisco IOS / IOS-XE', (m) => `configure terminal\nlogging host ${m}\nlogging trap informational\nlogin on-failure log\nlogin on-success log\narchive\n log config\n  logging enable\n  notify syslog\nend\nsend log ${DEV_TEST}`],
        ['MikroTik RouterOS', (m) => `/system logging action add name=vncybereye target=remote remote=${m} remote-port=514\n/system logging add topics=info action=vncybereye\n/system logging add topics=warning action=vncybereye\n/system logging add topics=error action=vncybereye\n/system logging add topics=account action=vncybereye\n:log warning "${DEV_TEST}"`],
        ['FortiGate', (m) => `config log syslogd setting\n    set status enable\n    set server "${m}"\n    set port 514\n    set mode udp\nend\n# kiểm tra: đăng nhập quản trị một lần rồi xem bảng dưới`],
        ['Huawei (VRP)', (m) => `system-view\ninfo-center enable\ninfo-center loghost ${m}\ninfo-center source default channel loghost log level informational\nreturn\nsave`],
        ['Linux / OpenWrt / thiết bị có rsyslog', (m) => `echo '*.info @${m}:514' | sudo tee /etc/rsyslog.d/90-vncybereye.conf\nsudo systemctl restart rsyslog\nlogger ${DEV_TEST}`],
        ['DrayTek, TP-Link, Ubiquiti… (giao diện web)', (m) => `Vào mục System / Syslog (hoặc Log / Remote log):\n  Máy chủ syslog: ${m}   Cổng: 514   Giao thức: UDP\n  Mức: Information (hoặc Notice)\nLưu, rồi đăng nhập quản trị lại một lần để thiết bị sinh nhật ký.`]];
      function devState(d) {
        const sl = d.syslog, n = (d.devices || []).length, t = (d.devices || []).filter(x => x.tested).length;
        if (sl && !sl.on) return h('p', { class: 'small' }, h('span', { class: 'st' }, 'Chưa bật bộ nhận syslog'), ' — xem Cách bật, bước 1.');
        return h('p', { class: 'small' }, h('span', { class: 'st ' + (n ? 'on' : sl ? 'wait' : '') }, n ? `${n} thiết bị đang gửi nhật ký` : 'Bộ nhận đã bật, chưa có thiết bị gửi'),
          n ? ` · ${t} đã gửi dòng thử` : null);
      }
      function deviceDrawer(d) {
        const box = $('#d-body'); openDrawer();
        const sl = d.syslog, mgr = d.manager || location.hostname;
        const pick = h('div', { class: 'seg sm wrap', role: 'group', 'aria-label': 'Hãng thiết bị' }), out = h('div');
        const show = (i) => { pick.querySelectorAll('button').forEach((b, j) => b.classList.toggle('on', i === j)); put(out, copyBox(DEV_HOWTO[i][1](mgr), 'Sao chép cấu hình')); };
        DEV_HOWTO.forEach(([name], i) => pick.append(h('button', { onclick: () => show(i), raw: true }, name)));   // tên hãng: tên riêng
        put(box, h('h2', { id: 'd-title' }, 'Thiết bị mạng gửi nhật ký về VNCyberEye'),
          h('h3', {}, '1. Bật bộ nhận syslog trên máy chủ (một lần)'),
          sl && sl.on ? h('div', { class: 'banner good', role: 'status' }, 'Đang bật: cổng ', h('code', {}, `${sl.port}/${sl.protocol}`), ', nhận từ ', h('code', {}, sl.allowed.join(', ') || '(chưa ghi dải nào)'), '. Đổi dải mạng: thêm dòng mới như dưới đây (dòng sau thắng dòng trước).')
            : sl ? h('div', { class: 'banner warn', role: 'status' }, 'Chưa bật.') : h('p', { class: 'muted small' }, 'Chưa đọc được cấu hình máy chủ (tài khoản cần quyền xem cấu hình Wazuh).'),
          h('p', {}, 'Trên máy chủ VNCyberEye, ghi dải mạng của thiết bị vào ', h('code', {}, '.env'), ' rồi áp dụng. Chỉ những địa chỉ này được gửi; gói tin từ nơi khác bị bỏ qua.'),
          copyBox(`cd /opt/vncybereye\necho 'SYSLOG_ALLOWED_IPS=192.168.1.0/24' >> .env   # sửa thành dải mạng thật của thiết bị\npython3 wazuh/manager_conf.py config/wazuh_cluster/wazuh_manager.conf\ndocker compose up -d --force-recreate wazuh.manager`, 'Sao chép lệnh bật bộ nhận'),
          h('p', { class: 'muted small' }, 'Thiết bị phải tới được máy chủ qua cổng ', h('code', {}, '514/udp'), ': mở cổng này của dịch vụ ', h('code', {}, 'wazuh.manager'), ' (', h('code', {}, 'ports: ["514:514/udp"]'),
            ') và chỉ cho mạng nội bộ đi qua tường lửa. Không mở cổng này ra Internet.'),
          h('h3', { class: 'mt' }, '2. Cấu hình thiết bị gửi nhật ký về ', h('code', {}, mgr)),
          pick, out,
          h('h3', { class: 'mt' }, '3. Kiểm tra'),
          h('p', {}, 'Gửi một dòng có chữ ', h('code', {}, DEV_TEST), ' từ thiết bị (lệnh cuối ở bước 2), hoặc đăng nhập quản trị thiết bị một lần. Sau ít phút thiết bị hiện trong bảng "Thiết bị mạng gửi nhật ký" ở trang này.'),
          h('p', { class: 'muted small' }, 'Thiết bị phải gửi THẲNG về máy chủ: nhật ký đi qua một máy chủ syslog trung gian sẽ mang địa chỉ của máy trung gian. Chỉ cảnh báo, không chặn gì trên thiết bị.'));
        show(0);
      }
      function deviceTable(d) {
        const dv = d.devices;
        const fresh = (t) => t && Date.now() - t < 24 * 3600e3;
        return h('div', { class: 'card mt' }, h('h2', {}, 'Thiết bị mạng gửi nhật ký'),
          dv === null ? h('p', { class: 'muted' }, 'Chưa đọc được kho cảnh báo.')
            : !dv.length ? h('p', { class: 'empty' }, d.syslog && !d.syslog.on ? 'Chưa bật bộ nhận syslog. Bấm "Cách bật" ở thẻ Thiết bị mạng / tường lửa.' : 'Chưa có thiết bị nào gửi nhật ký trong 30 ngày.')
            : h('div', { class: 'tablewrap' }, h('table', {},
              h('thead', {}, h('tr', {}, ['Địa chỉ', 'Tên', 'Hãng', 'Nhật ký gần nhất', 'Cảnh báo / 30 ngày', 'Dòng thử'].map(t => h('th', {}, t)))),
              h('tbody', {}, dv.map(x => h('tr', {},
                h('td', {}, h('b', { raw: true }, x.ip)), h('td', {}, raw(x.name || '—')), h('td', {}, raw(x.vendor || 'Chưa nhận diện')),
                h('td', {}, h('span', { class: 'st ' + (fresh(x.last) ? 'on' : 'wait') }, x.last ? V.ago(x.last) : '—'), fresh(x.last) ? null : h('div', { class: 'muted small' }, 'im lặng hơn 1 ngày — thiết bị tắt hoặc mất đường tới máy chủ?')),
                h('td', {}, h('a', { href: '#', onclick: (e) => { e.preventDefault(); go('canh-bao', { loc: x.ip, h: 720, min: 0 }); } }, V.num(x.n)),
                  x.high ? h('span', { class: 'lv med', style: 'margin-left:6px' }, V.num(x.high) + ' từ mức 7') : null),
                h('td', {}, x.tested ? h('span', { class: 'st on' }, V.ago(x.tested)) : h('span', { class: 'muted' }, 'chưa'))))))),
          h('p', { class: 'muted small' }, 'Tên lấy từ phần đầu dòng syslog (nếu thiết bị có gửi). "Hãng" theo bộ giải mã của Wazuh; "Chưa nhận diện" vẫn được giám sát theo nội dung (đăng nhập, đổi cấu hình…).'));
      }
      function packCard(p, d) {
        const admin = d.admin;
        const st = !p.ready ? null : p.host === 'syslog' ? devState(d)
          : p.state === 'chua-bat' ? h('p', { class: 'small' }, h('span', { class: 'st' }, 'Chưa bật'))
          : p.state === 'khac' ? h('p', { class: 'small' }, h('span', { class: 'st wait' }, 'Cấu hình nhóm đã bị sửa tay'), ' — khác bản của gói; thêm máy sẽ hỏi trước khi thay.')
          : h('p', { class: 'small' }, h('span', { class: 'st ' + (p.members.length && p.confirmed === p.members.length ? 'on' : p.members.length ? 'wait' : '') },
            `${p.members.length} máy trong gói · ${p.confirmed} máy đã cài xong`));
        return h('div', { class: 'card pack' + (p.ready ? '' : ' soon') },
          h('h3', {}, p.title, ' ', p.ready ? null : h('span', { class: 'tag' }, 'Sắp có')),
          h('p', { class: 'muted small' }, tick(p.what)),
          h('ul', { class: 'small' }, p.detects.map(x => h('li', {}, tick(x)))),
          st,
          p.ready ? h('div', { class: 'actions' },
            admin && p.group ? h('button', { class: 'btn primary', onclick: () => membersDrawer(d, p) }, 'Thêm / gỡ máy') : null,
            p.host === 'syslog' ? h('button', { class: 'btn primary', onclick: () => deviceDrawer(d) }, 'Cách bật') : null,
            p.host === true ? h('button', { class: 'btn', onclick: () => hostDrawer(d, p.id) }, 'Lệnh cài trên máy') : null,
            p.host === 'windows' ? h('button', { class: 'btn', onclick: () => winSetup(p.id) }, 'Tệp cài cho Windows') : null,
            p.link ? h('a', { class: 'btn', href: '#/' + p.link }, 'Mở Chính sách AI') : null) : null);
      }
      async function protectPage(view) {
        const d = await api('packs');
        const ready = d.packs.filter(p => p.ready && p.group), s = d.summary;   // cột = gói gắn với máy có agent
        const cell = (r, p) => { const c = r.cells[p.id];
          const [txt, cls] = c.state === 'cho-may' ? [pkWait(p), 'wait'] : PK_ST[c.state];
          return h('td', {}, cls === '' && c.state !== 'da-cai' ? h('span', { class: 'muted' }, txt) : h('span', { class: 'st ' + cls }, txt),
            c.installed && c.state === 'da-cai' ? h('div', { class: 'muted small' }, 'xác nhận ' + V.ago(c.installed)) : null,
            c.n ? h('div', { class: 'small' }, h('a', { href: '#', onclick: (e) => { e.preventDefault(); go('canh-bao', { agent: r.name, group: p.ruleGroup, h: 720, min: 0 }); } }, `${V.num(c.n)} cảnh báo / 30 ngày`)) : null); };
        put(view,
          h('div', { class: 'banner ' + (s.agents && s.protected === s.agents ? 'good' : 'warn') },
            h('span', {}, `${s.protected}/${s.agents} máy đã có ít nhất một gói bảo vệ đang chạy` + (s.waiting ? `; ${s.waiting} máy đã vào gói nhưng chưa xác nhận cài xong trên máy.` : '.'))),
          !d.signals ? h('div', { class: 'banner warn', role: 'alert' }, 'Chưa đọc được kho cảnh báo nên chưa biết máy nào đã cài xong. Thử tải lại sau ít phút.') : null,
          h('p', { class: 'muted' }, 'Ba bước cho mỗi loại máy: chọn gói → thêm máy vào gói (máy tự nhận cấu hình giám sát trong vài phút) → chạy một lệnh trên máy nếu gói cần. "Đã cài" chỉ hiện khi máy thật sự gửi tín hiệu xác nhận về.'),
          h('div', { class: 'grid g3 mt packs' }, d.packs.map(p => packCard(p, d))),
          h('div', { class: 'card mt' }, h('h2', {}, 'Độ phủ theo máy'),
            h('div', { class: 'tablewrap' }, h('table', {},
              h('thead', {}, h('tr', {}, h('th', {}, 'Máy'), h('th', {}, 'Hệ điều hành'), ready.map(p => h('th', {}, p.title)))),
              h('tbody', {}, d.rows.length ? d.rows.map(r => h('tr', {},
                h('td', {}, h('a', { href: '#/may/' + r.id }, h('b', { raw: true }, r.name)), ' ', h('span', { class: 'st ' + V.agentStatus(r.status)[1] }, V.agentStatus(r.status)[0])),
                h('td', {}, raw(r.os || '—')), ready.map(p => cell(r, p))))
                : h('tr', {}, h('td', { colspan: 2 + ready.length, class: 'empty' }, 'Chưa có máy nào đăng ký.')))))),
          d.packs.some(p => p.host === 'syslog' && p.ready) ? deviceTable(d) : null,
          h('p', { class: 'muted small' }, 'Tín hiệu xác nhận và số cảnh báo tính trong 30 ngày gần nhất. Máy chạy lệnh cài rồi mà sau vài phút vẫn "chờ": kiểm tra máy đã vào gói chưa (agent cần cấu hình của gói để đọc nhật ký ghi nhận), rồi chạy lại lệnh.'));
      }
    
      // ---------- Kiểm soát AI ----------
      async function ai(view) {
        const d = await api('ai?h=' + state.h);
        const n = (arr, k) => (arr.find(x => x.name === k) || { n: 0 }).n;
        const tot = d.total;
        put(view,
          h('p', { class: 'muted' }, 'CyberEye-aiguard kiểm tra câu hỏi, văn bản dán và file người dùng gửi cho dịch vụ AI (qua API hoặc trang chat như ChatGPT, Gemini…). Dữ liệu nhạy cảm bị che hoặc chặn TRƯỚC khi ra ngoài; nội dung không bị lưu lại.'),
          h('div', { class: 'grid g4' },
            h('div', { class: 'card kpi' }, h('div', { class: 'l' }, 'Sự kiện cần chú ý'), h('div', { class: 'n' }, V.num(tot)), h('div', { class: 'h' }, 'trong ' + state.me.ranges[d.hours] + ' qua')),
            h('div', { class: 'card kpi crit' }, h('div', { class: 'l' }, 'Đã chặn'), h('div', { class: 'n' }, V.num(n(d.verdict, 'block'))), h('div', { class: 'h' }, 'dữ liệu không ra ngoài')),
            h('div', { class: 'card kpi high' }, h('div', { class: 'l' }, 'Đã che dữ liệu'), h('div', { class: 'n' }, V.num(n(d.verdict, 'redact'))), h('div', { class: 'h' }, 'gửi đi bản đã che')),
            h('div', { class: 'card kpi med' }, h('div', { class: 'l' }, 'Chỉ ghi nhận'), h('div', { class: 'n' }, V.num(n(d.verdict, 'alert'))), h('div', { class: 'h' }, 'nội dung đã gửi đi'))),
          d.time ? h('div', { class: 'mt' }, chartCard('Sự kiện dùng AI theo thời gian', d.time, [{ name: 'Chỉ ghi nhận', cls: 'low', i: 0 }, { name: 'Đã che dữ liệu', cls: 'med', i: 1 }, { name: 'Đã chặn', cls: 'high', i: 2 }], { h: 190, w: 1180 })) : null,
          h('div', { class: 'grid g3', style: 'margin-top:16px' },
            listCard('Người dùng', '', d.users.map(x => [raw(x.name), x.n, null, () => go('canh-bao', { q: x.name, group: 'ai_usage', min: 0 })])),
            listCard('Trang / dịch vụ AI', '', d.sites.concat(d.providers.filter(p => p.name !== 'web')).map(x => [raw(x.name), x.n, null, null])),
            listCard('Loại dữ liệu nhạy cảm', '', d.dlp.map(x => [raw(x.name), x.n, null, null]))),
          h('div', { class: 'card', style: 'margin-top:16px' }, h('h2', {}, 'Sự kiện gần nhất'),
            d.items.length ? h('ul', { class: 'list' }, d.items.map(a => h('li', {}, h('button', { class: 'row', onclick: () => detail(a) },
              h('span', { class: 't' }, lvBadge(a.rule.level), ' ', raw(a.rule.description)), h('span', { class: 'muted small' }, V.time(a.timestamp))))))
              : h('p', { class: 'empty' }, 'Không có sự kiện nào.')));
      }
    
      // Dải tình trạng: 4 câu hỏi quản trị viên hỏi đầu tiên mỗi sáng
      function statusStrip(ag, hl, vu) {
        const items = [];
        if (ag) { const on = ag.items.filter(x => x.status === 'active').length, n = ag.items.length;
          items.push(h('a', { href: '#/may' }, h('span', { class: 'k' }, 'Máy giám sát'), h('span', { class: 'v' }, h('span', { class: 'st ' + (on === n ? 'on' : 'off') }), `${on}/${n} đang hoạt động`))); }
        const last = hl && hl.ingest && hl.ingest.last;
        if (hl) { const age = last ? (Date.now() - last) / 60000 : Infinity;
          items.push(h('a', { href: '#/he-thong' }, h('span', { class: 'k' }, 'Dữ liệu mới nhất'),
            h('span', { class: 'v' }, h('span', { class: 'st ' + (age < 10 ? 'on' : age < 60 ? 'wait' : 'off') }), last ? V.ago(last) : 'không có trong 1 giờ qua'))); }
        if (vu) { const c = vu.sev.Critical || 0, hi = vu.sev.High || 0;
          items.push(h('a', { href: '#/lo-hong' }, h('span', { class: 'k' }, 'Lỗ hổng phần mềm'),
            h('span', { class: 'v' }, c ? h('span', { class: 'lv crit' }, V.num(c) + ' nghiêm trọng') : null, h('span', { class: 'lv high' }, V.num(hi) + ' cao')))); }
        if (hl) { const bad = sysProblems(hl);
          items.push(h('a', { href: '#/he-thong' }, h('span', { class: 'k' }, 'Hệ thống VNCyberEye'),
            h('span', { class: 'v' }, h('span', { class: 'st ' + (bad.length ? 'off' : 'on') }), bad.length ? bad.length + ' vấn đề cần xem' : 'Hoạt động bình thường'))); }
        return items.length ? h('div', { class: 'status' }, items) : null;
      }
      function sysProblems(hl) {
        const out = [];
        if (hl.manager) { for (const d of V.DAEMONS_REQUIRED) if (hl.manager[d] && hl.manager[d] !== 'running') out.push(`Tiến trình "${V.DAEMONS[d]}" đang dừng`); }
        else out.push('Không đọc được trạng thái máy chủ phân tích');
        if (hl.indexer && hl.indexer.status === 'red') out.push('Kho dữ liệu báo lỗi: một phần dữ liệu không đọc được');
        for (const d of hl.disk || []) if (d.pct >= 85) out.push(`Ổ đĩa kho dữ liệu đã dùng ${d.pct}%`);
        if (hl.ingest && (!hl.ingest.last || Date.now() - hl.ingest.last > 60 * 60000)) out.push('Không nhận được cảnh báo nào trong 1 giờ qua');
        return out;
      }
    
      // ---------- Chi tiết một máy ----------
      async function agentPage(view, id) {
        const d = await api('agent?id=' + encodeURIComponent(id));
        const a = d.agent || { id, name: 'Máy ' + id };
        $('#title').replaceChildren(raw(a.name));
        CORE.chrome.setBreadcrumbs([{ text: 'VNCyberEye', href: CORE.http.basePath.prepend('/app/vce-tong-quan') },
          { text: 'Máy giám sát', href: CORE.http.basePath.prepend('/app/vce-may') }, { text: a.name }]);
        const [st, cls] = V.agentStatus(a.status);
        const os = a.os ? [a.os.name, a.os.version].filter(Boolean).join(' ') : '';
        const restart = state.me.admin && a.status === 'active' ? h('button', { class: 'btn', onclick: async (e) => {
          if (!confirm(`Khởi động lại phần mềm giám sát trên máy ${a.name}? Máy sẽ ngừng gửi dữ liệu khoảng 10–30 giây.`)) return;
          const b = e.currentTarget; b.disabled = true;
          try { await api('agent/restart', { method: 'POST', body: JSON.stringify({ id: a.id }) }); toast('Đã gửi lệnh khởi động lại tới ' + a.name + '.'); }
          catch (err) { toast(err.message); }
          b.disabled = false; } }, icon('refresh'), 'Khởi động lại agent') : null;
        const al = d.alerts7d, vs = d.vulns || {};
        put(view,
          h('div', { class: 'card' }, h('div', { class: 'head' }, h('div', { class: 'os' }, icon('server')),
            h('div', {}, h('h2', {}, raw(a.name)), h('div', { class: 'muted' }, h('span', { class: 'st ' + cls }, st), ' · ', raw(a.ip || ''), os ? [' · ', raw(os)] : null)),
            h('div', { class: 'actions' }, h('button', { class: 'btn', onclick: () => go('canh-bao', { agent: a.name, min: 0 }) }, 'Xem cảnh báo'), restart))),
          a.status && a.status !== 'active' ? h('div', { class: 'banner bad mt' }, 'Máy này không gửi dữ liệu nên đang KHÔNG được giám sát. Kiểm tra máy còn bật, còn mạng tới máy chủ (cổng 1514), và dịch vụ wazuh-agent đang chạy.') : null,
          h('div', { class: 'grid g3 mt' },
            card('Cảnh báo 7 ngày qua', al ? [al.time ? h('div', { class: 'mini' }, h('div', { class: 'legend' }, SEVS.slice(1).reverse().map(x => h('span', {}, h('i', { class: 'sv-' + x.cls }), x.name))), (() => { const b = h('div', { class: 'plot' }); fit(b, (w) => put(b, stackChart(al.time, SEVS.slice(1), 170, w))); return b; })()) : null, h('div', { class: 'grid g2 mt' },
              h('button', { class: 'card kpi high', onclick: () => go('canh-bao', { agent: a.name, min: 12 }) }, h('div', { class: 'l' }, 'Cao trở lên'), h('div', { class: 'n' }, V.num(al.sev.cao))),
              h('button', { class: 'card kpi med', onclick: () => go('canh-bao', { agent: a.name, min: 7, max: 11 }) }, h('div', { class: 'l' }, 'Trung bình'), h('div', { class: 'n' }, V.num(al.sev.tb)))),
              al.rules.length ? h('ul', { class: 'list mt' }, al.rules.map(r => h('li', {}, h('button', { class: 'row', onclick: () => go('canh-bao', { agent: a.name, rule: r.id, min: 0 }) },
                h('span', { class: 't' }, lvBadge(r.level), ' ', raw(r.desc)), h('span', { class: 'count' }, V.num(r.n)))))) : h('p', { class: 'empty' }, 'Không có cảnh báo từ mức Trung bình trở lên.')]
              : h('p', { class: 'empty' }, 'Chưa đọc được.')),
            card(['Lỗ hổng phần mềm', h('a', { class: 'link', href: '#/lo-hong', onclick: () => { state.vf = { agent: a.name }; } }, 'Xem tất cả')],
              d.vulns ? h('ul', { class: 'list' }, ['Critical', 'High', 'Medium', 'Low'].map(k => { const sv = V.vulnSev(k);
                return h('li', {}, h('span', { class: 't' }, h('span', { class: 'lv ' + sv.key }, sv.name)), h('span', { class: 'count' }, V.num(vs[k] || 0))); }))
                : h('p', { class: 'empty' }, 'Chưa đọc được.')),
            card(['Cấu hình an toàn', h('a', { class: 'link', href: '#/cau-hinh' }, 'Xem tất cả')],
              d.sca && d.sca.length ? h('ul', { class: 'list' }, d.sca.map(x => h('li', {}, h('span', { class: 't' }, raw(x.name), h('div', { class: 'score' }, meter(x.score), h('b', {}, x.score + '%'))),
                h('button', { class: 'btn', onclick: () => scaDrawer(a.id, a.name, x.policy, x.name) }, V.num(x.fail) + ' mục chưa đạt'))))
                : h('p', { class: 'empty' }, d.live ? 'Máy chưa có kết quả quét cấu hình.' : 'Chưa đọc được trạng thái trực tiếp từ Wazuh.'))),
          h('div', { class: 'card mt' }, h('h2', {}, 'Thông tin máy'), h('dl', { class: 'kv' },
            h('dt', {}, 'Mã máy'), h('dd', {}, raw(a.id)), h('dt', {}, 'Địa chỉ IP'), h('dd', {}, raw(a.ip || '—')),
            h('dt', {}, 'Hệ điều hành'), h('dd', {}, raw(os || '—')), h('dt', {}, 'Phiên bản agent'), h('dd', {}, raw(a.version || '—')),
            h('dt', {}, 'Nhóm'), h('dd', { id: 'ag-groups' }, groupChips(a)),
            h('dt', {}, 'Liên lạc gần nhất'), h('dd', {}, a.lastKeepAlive ? `${V.time(a.lastKeepAlive)} (${V.ago(a.lastKeepAlive)})` : '—'),
            h('dt', {}, 'Ngày đăng ký'), h('dd', {}, a.dateAdd ? V.time(a.dateAdd) : '—'))));
      }
    
      // nhóm của một máy + (quản trị viên) đổi nhóm ngay tại chỗ: tick nhóm, default luôn giữ
      function groupChips(a) {
        const mine = a.group || [];
        const box = h('div', { class: 'xl-box', hidden: true });
        const edit = async () => {
          const gl = await api('groups').catch((e) => ({ items: [], err: e.message }));
          const cks = gl.items.map(g => h('label', { class: 'ckl' }, h('input', { type: 'checkbox', value: g.name, checked: mine.includes(g.name), disabled: g.name === 'default' }), ' ', raw(g.name),
            g.name === 'default' ? h('span', { class: 'muted small' }, ' (mọi máy luôn thuộc)') : null));
          const msg = h('p', { class: 'err small' });
          const save = h('button', { class: 'btn primary', onclick: async () => {
            const want = new Set(cks.map(l => l.querySelector('input')).filter(i => i.checked).map(i => i.value));
            const add = [...want].filter(g => !mine.includes(g)), del = mine.filter(g => g !== 'default' && !want.has(g));
            if (!add.length && !del.length) { box.hidden = true; return; }
            save.disabled = true;
            try {
              for (const g of add) await groupMembers(g, [a.id], true);
              for (const g of del) await groupMembers(g, [a.id], false);
              toast(`Đã đổi nhóm của ${a.name}. Máy nhận cấu hình mới trong vài phút.`); route();
            } catch (e) { msg.textContent = e.message; save.disabled = false; }
          } }, 'Lưu nhóm');
          put(box, gl.err ? h('p', { class: 'err' }, gl.err) : h('div', { class: 'ckgrid' }, cks),
            h('div', { class: 'actions', style: 'margin:0' }, save, h('button', { class: 'btn', onclick: () => { box.hidden = true; } }, 'Huỷ'),
              h('a', { class: 'link', href: '#/giam-sat' }, 'Tạo nhóm mới / xem cấu hình nhóm')), msg);
          box.hidden = false;
        };
        return [mine.map(g => h('span', { class: 'tag', raw: true }, g)), state.me.admin ? h('button', { class: 'link', onclick: edit, style: 'margin-left:8px' }, 'Đổi nhóm') : null, box];
      }
    
      // ---------- Thêm máy: cài agent TỪ MÁY CHỦ VNCyberEye (không cần Internet), đăng ký bằng mật khẩu, chọn gói bảo vệ ngay lúc cài ----------
      // Bộ cài do wazuh/fetch-agent-packages.sh tải về máy chủ (đã kiểm SHA-512 với Wazuh); máy cài tải qua /api/vncybereye/tai/<tệp>
      // và kiểm SHA-256 với giá trị nằm SẴN trong lệnh → tải qua chứng chỉ tự ký vẫn không bị tráo tệp. Mật khẩu chỉ quản trị viên thấy.
      const AG_OS = [['linux', 'Máy Linux'], ['ssh', 'Nhiều máy Linux (SSH)'], ['win', 'Windows'], ['mac', 'macOS']];
      const clean = (v) => String(v).replace(/[^\w.-]/g, '');
      const packOs = (k) => (k === 'win' ? 'windows' : k === 'linux' || k === 'ssh' ? 'linux' : 'none');   // gói bảo vệ chọn được khi cài, theo loại máy   // chỉ chữ, số, . _ - → lệnh dán vào shell không bị chèn ký tự lạ
      // lệnh một dòng cho MỘT máy Linux (không có dấu nháy đơn: tệp cài nhiều máy bọc lệnh này trong '…')
      function linuxCmd(d, f) {
        const s = d.pkgs.scripts['agent-linux.sh'], u = f.url + '/api/vncybereye/tai/agent-linux.sh';
        const packs = [...f.packs].filter(id => d.packs.some(p => p.id === id && p.os === 'linux'));
        return `{ curl -fsSk ${u} || wget -qO- --no-check-certificate ${u}; } > /tmp/vce-agent.sh && echo "${s}  /tmp/vce-agent.sh" | sha256sum -c --quiet && ` +
          `sudo sh /tmp/vce-agent.sh --url ${f.url} --manager ${clean(f.manager)} --pass ${d.pass} --groups ${f.grp()} --manifest ${d.pkgs.manifest}` +
          (f.name && f.os === 'linux' ? ` --name ${clean(f.name)}` : '') + (packs.length ? ` --packs ${packs.join(',')} --setup ${d.pkgs.scripts['host-setup.sh']}` : '');
      }
      function sshScript(d, f, hosts) {
        return ['#!/bin/sh',
          `# VNCyberEye — cài Wazuh agent cho ${hosts.length} máy Linux qua SSH. Chạy trên máy quản trị SSH được tới các máy: sh vncybereye-cai-nhieu-may.sh`,
          '# Mỗi máy tự tải bộ cài từ máy chủ VNCyberEye (kiểm SHA-256), đăng ký bằng mật khẩu, bật gói bảo vệ đã chọn. Máy đã có agent: không cài lại.',
          '# sudo có thể hỏi mật khẩu của từng máy. Tệp có mật khẩu đăng ký agent: xoá sau khi dùng.',
          `CMD='${linuxCmd(d, f)}'`, 'OK=; LOI=',
          `for H in ${hosts.join(' ')}; do`,
          '  echo; echo "===== $H"',
          '  if ssh -t -o ConnectTimeout=10 "$H" "$CMD"; then OK="$OK $H"; else LOI="$LOI $H"; fi',
          'done',
          'echo; echo "Đã cài:${OK:- (không máy nào)}"', '[ -z "$LOI" ] || { echo "LỖI ở:$LOI (xem thông báo phía trên từng máy)"; exit 1; }', ''].join('\n');
      }
      function macCmd(d, f) {
        const fs = d.pkgs.files, v = d.pkgs.version, a = `wazuh-agent-${v}-1.arm64.pkg`, i = `wazuh-agent-${v}-1.intel64.pkg`;
        const m = clean(f.manager);
        return `if [ "$(uname -m)" = arm64 ]; then F=${a}; S=${fs[a].sha256}; else F=${i}; S=${fs[i].sha256}; fi; ` +
          `curl -fsSk ${f.url}/api/vncybereye/tai/$F -o /tmp/vce-agent.pkg && echo "$S  /tmp/vce-agent.pkg" | shasum -a 256 -c -s && ` +
          `echo "WAZUH_MANAGER='${m}' && WAZUH_REGISTRATION_SERVER='${m}' && WAZUH_REGISTRATION_PASSWORD='${d.pass}' && WAZUH_AGENT_GROUP='${f.grp()}'${f.name ? ` && WAZUH_AGENT_NAME='${clean(f.name)}'` : ''}" > /tmp/wazuh_envs && ` +
          `sudo installer -pkg /tmp/vce-agent.pkg -target / && sudo /Library/Ossec/bin/wazuh-control start; rm -f /tmp/wazuh_envs /tmp/vce-agent.pkg`;
      }
      // tệp .cmd cho Windows: bấm đúp → tự xin quyền quản trị → chạy phần PowerShell nằm cuối chính tệp này
      function winCmd(d, f) {
        const file = `wazuh-agent-${d.pkgs.version}-1.msi`, m = clean(f.manager);
        const ps = ['#VCEPS#', '$ErrorActionPreference = "Stop"', '[Console]::OutputEncoding = [Text.Encoding]::UTF8',
          `$URL = "${f.url}"; $MGR = "${m}"; $PASS = "${d.pass}"; $GRP = "${f.grp()}"; $FILE = "${file}"; $SHA = "${d.pkgs.files[file].sha256}"; $NAME = ""`,   // một tệp cho nhiều máy: tên = tên máy tính
          // gói bảo vệ Windows: sau khi agent kết nối, tải host-setup-windows.ps1 (kiểm SHA-256) và chạy — bật chính sách ghi nhận + gửi xác nhận
          `$PACKS = "${[...f.packs].filter(id => d.packs.some(p => p.id === id && p.os === 'windows')).join(',')}"; $SETUP_SHA = "${d.pkgs.scripts['host-setup-windows.ps1'] || ''}"`,
          'try {',
          '  if (Get-Service WazuhSvc -ErrorAction SilentlyContinue) { Write-Host "Máy đã có Wazuh agent: không cài lại." }',
          '  else {',
          '    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12',
          '    [Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }   # chứng chỉ nội bộ tự ký; tệp vẫn được kiểm SHA-256 bên dưới',
          '    $msi = Join-Path $env:TEMP $FILE',
          '    Write-Host "Tải bộ cài từ máy chủ VNCyberEye..."',
          '    try { (New-Object Net.WebClient).DownloadFile("$URL/api/vncybereye/tai/$FILE", $msi) } catch { throw "Không tải được bộ cài từ $URL (máy này có tới được máy chủ VNCyberEye qua cổng 443 không?)" }',
          '    if ((Get-FileHash $msi -Algorithm SHA256).Hash.ToLower() -ne $SHA) { Remove-Item $msi -Force; throw "Mã kiểm SHA-256 của bộ cài KHÔNG khớp: tệp bị thay đổi trên đường truyền. Không cài." }',
          '    $a = "/i `"$msi`" /q WAZUH_MANAGER=$MGR WAZUH_REGISTRATION_SERVER=$MGR WAZUH_REGISTRATION_PASSWORD=$PASS WAZUH_AGENT_GROUP=$GRP"',
          '    if ($NAME) { $a += " WAZUH_AGENT_NAME=$NAME" }',
          '    Write-Host "Cài Wazuh agent (nhóm: $GRP)..."',
          '    $p = Start-Process msiexec.exe -ArgumentList $a -Wait -PassThru',
          '    Remove-Item $msi -Force -ErrorAction SilentlyContinue',
          '    if ($p.ExitCode -ne 0) { throw "Trình cài msiexec báo lỗi $($p.ExitCode)." }',
          '  }',
          '  Start-Service WazuhSvc',
          '  $st = Join-Path ${env:ProgramFiles(x86)} "ossec-agent\\wazuh-agent.state"',
          '  for ($i = 0; $i -lt 45; $i++) { if ((Test-Path $st) -and (Select-String -Path $st -Pattern "status=.connected." -Quiet)) { break }; Start-Sleep 2 }',
          '  if (-not ((Test-Path $st) -and (Select-String -Path $st -Pattern "status=.connected." -Quiet))) {',
          '    throw "Agent chưa kết nối được tới $MGR. Kiểm tra tường lửa (TCP 1514, 1515) và mật khẩu đăng ký; nhật ký: ${env:ProgramFiles(x86)}\\ossec-agent\\ossec.log"',
          '  }',
          '  Write-Host "Xong: máy $env:COMPUTERNAME đã cài Wazuh agent và đang gửi dữ liệu. Xem ở trang Máy giám sát." -ForegroundColor Green',
          '  if ($PACKS) {',
          '    Write-Host "Bật gói bảo vệ trên máy ($PACKS)..."',
          '    $ps1 = Join-Path $env:TEMP "vncybereye-setup.ps1"',
          '    try { (New-Object Net.WebClient).DownloadFile("$URL/api/vncybereye/tai/host-setup-windows.ps1", $ps1) } catch { throw "Không tải được script gói bảo vệ từ $URL." }',
          '    if ((Get-FileHash $ps1 -Algorithm SHA256).Hash.ToLower() -ne $SETUP_SHA) { Remove-Item $ps1 -Force; throw "Mã kiểm SHA-256 của script gói bảo vệ KHÔNG khớp. Không chạy." }',
          '    & ([scriptblock]::Create([IO.File]::ReadAllText($ps1, [Text.Encoding]::UTF8)))',
          '    Remove-Item $ps1 -Force -ErrorAction SilentlyContinue',
          '    if (-not $?) { throw "Bật gói bảo vệ chưa xong (xem thông báo phía trên)." }',
          '    Write-Host "Nếu máy đã có agent từ trước: thêm máy vào gói ở trang Bảo vệ hệ thống để agent nhận cấu hình của gói." -ForegroundColor Yellow',
          '  }',
          '} catch { Write-Host ("LỖI: " + $_.Exception.Message) -ForegroundColor Red; exit 1 }'];
        return ['@echo off', 'chcp 65001 >nul',
          'rem VNCyberEye - cai Wazuh agent tu may chu VNCyberEye (khong can Internet). Bam dup; may se hoi quyen quan tri.',
          'rem Tep co mat khau dang ky agent: xoa sau khi dung.',
          'net session >nul 2>&1',
          `if errorlevel 1 ( powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs" & exit /b )`,
          `powershell -NoProfile -ExecutionPolicy Bypass -Command "$s = [IO.File]::ReadAllText('%~f0', [Text.Encoding]::UTF8); iex $s.Substring($s.IndexOf('#VCE' + 'PS#'))"`,
          'pause', 'exit /b', ...ps, ''].join('\r\n');
      }
      function saveFile(name, text, type) {
        const a = h('a', { href: URL.createObjectURL(new Blob([text], { type })), download: name });
        document.body.appendChild(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
      }
      async function addAgent(view) {
        let d = await api('enroll');
        // WAZUH_AGENT_GROUP thay HẲN nhóm của máy: ghi 'web' thôi thì máy KHÔNG thuộc default (mất cấu hình chung) → luôn ghép 'default,…'
        const f = { os: 'linux', manager: d.manager || '', url: location.origin, groups: new Set(['default']), packs: new Set(), name: '', hosts: '' };
        // mở từ trang Bảo vệ hệ thống (nút "Tệp cài cho Windows"): chọn sẵn loại máy + gói
        const pre = state.addPre; state.addPre = null;
        if (pre) { f.os = pre.os; for (const id of pre.packs || []) if (d.packs.some(p => p.id === id)) f.packs.add(id); }
        const has = (g) => d.groups.some(x => x.name === g);
        f.grp = () => ['default', ...[...f.groups].filter(g => g !== 'default'), ...d.packs.filter(p => f.packs.has(p.id)).map(p => p.group)]
          .map(clean).filter((g, i, a) => g && a.indexOf(g) === i).join(',');
        const out = h('div'), opts = h('div', { class: 'form mt' });
        const cmdBox = (title, text) => h('div', { class: 'mt' }, h('h3', { class: 'small muted', style: 'margin:0 0 6px' }, title), copyBox(text));
        const step = (n, text) => h('li', {}, text);
        const hostList = () => f.hosts.split(/[\s,]+/).filter(Boolean);
        const badHosts = () => hostList().filter(x => !/^([A-Za-z0-9._-]{1,32}@)?[A-Za-z0-9.:-]{1,253}$/.test(x));
        const draw = () => {
          const loop = /^(127\.|0\.0\.0\.0$|localhost$|::1$|$)/i.test(clean(f.manager));
          const urlOk = /^https?:\/\/[A-Za-z0-9.-]+(:\d{1,5})?$/.test(f.url);
          const blocks = [];
          // địa chỉ trỏ về chính máy: cảnh báo nhưng vẫn hiện lệnh (sửa ở ô bên trên là lệnh đổi theo)
          if (loop && d.pass && d.pkgs.ready) blocks.push(h('div', { class: 'banner warn', role: 'alert' }, clean(f.manager) ? ['Địa chỉ ', h('code', {}, raw(clean(f.manager))), ' trỏ về chính máy cài agent, máy đó sẽ không gửi được dữ liệu về. '] : 'Chưa có địa chỉ máy chủ. ',
            'Nhập địa chỉ IP trong mạng nội bộ (ví dụ 192.168.1.10) hoặc tên miền của máy chủ VNCyberEye.', state.me.admin ? [' Đặt cố định ở ', h('a', { href: '#/cai-dat' }, 'Cài đặt chung'), '.'] : null));
          if (!d.pass) blocks.push(h('div', { class: 'banner warn', role: 'alert' }, d.passSet ? 'Lệnh cài có mật khẩu đăng ký agent nên chỉ quản trị viên xem được.'
            : 'Máy chủ chưa có mật khẩu đăng ký agent (AGENT_ENROLL_PASSWORD). Quản trị viên chạy lại setup.sh để tạo.'));
          else if (!d.pkgs.ready) blocks.push(h('div', { class: 'banner warn', role: 'alert' }, 'Máy chủ chưa có bộ cài agent. Quản trị viên chạy trên máy chủ (cần Internet một lần): ', h('code', {}, 'sh wazuh/fetch-agent-packages.sh')));
          else if (!urlOk) blocks.push(h('p', { class: 'err' }, 'Địa chỉ web không hợp lệ (dạng https://ten-may hoặc https://192.168.1.10).'));
          else if (f.os === 'linux') blocks.push(cmdBox('2. Dán vào cửa sổ dòng lệnh của máy Linux (tài khoản có quyền sudo)', linuxCmd(d, f)),
            h('ol', { class: 'small agsteps' }, step(1, ['Tải script cài từ máy chủ VNCyberEye, kiểm mã ', h('code', {}, 'SHA-256'), ' rồi mới chạy.']),
              step(2, ['Tự nhận loại máy (', h('code', {}, 'Ubuntu / Debian'), ' hoặc ', h('code', {}, 'RHEL / CentOS / Rocky'), '; bộ xử lý ', h('code', {}, 'x86_64'), ' hoặc ', h('code', {}, 'aarch64'), '), tải đúng bộ cài, kiểm mã, cài và đăng ký bằng mật khẩu. Máy đã có agent thì không cài lại.']),
              step(3, f.packs.size ? 'Chờ agent kết nối, rồi bật phần trên máy của gói bảo vệ đã chọn (auditd). Máy hiện "Đã cài" ở trang Bảo vệ hệ thống.' : 'Chờ agent kết nối; báo rõ nếu sai mật khẩu, trùng tên máy hoặc bị chặn cổng.')));
          else if (f.os === 'ssh') {
            const hs = hostList(), bad = badHosts();
            if (!hs.length) blocks.push(h('p', { class: 'muted' }, 'Nhập danh sách máy ở bước 1.'));
            else if (bad.length) blocks.push(h('p', { class: 'err' }, 'Địa chỉ không hợp lệ: ', raw(bad.slice(0, 5).join(', '))));
            else {
              const text = sshScript(d, f, hs);
              blocks.push(h('h3', { class: 'small muted', style: 'margin:0 0 6px' }, `2. Tải tệp cài cho ${hs.length} máy, chạy trên máy quản trị SSH được tới các máy`),
                h('div', { class: 'row' }, h('button', { class: 'btn primary', onclick: () => saveFile('vncybereye-cai-nhieu-may.sh', text, 'text/x-sh') }, 'Tải tệp vncybereye-cai-nhieu-may.sh')),
                cmdBox('Chạy', 'sh vncybereye-cai-nhieu-may.sh'),
                h('p', { class: 'muted small' }, 'Cài lần lượt từng máy; cuối cùng in danh sách máy cài xong và máy lỗi. Chạy lại không sao: máy đã có agent sẽ được bỏ qua. Mỗi máy cần tới được máy chủ VNCyberEye (cổng 443, 1514, 1515).'),
                h('details', { class: 'mt' }, h('summary', {}, 'Xem nội dung tệp'), h('div', { class: 'cmd' }, h('pre', { raw: true }, text))));
            }
          } else if (f.os === 'win') {
            const text = winCmd(d, f);
            blocks.push(h('h3', { class: 'small muted', style: 'margin:0 0 6px' }, '2. Tải tệp cài cho Windows'),
              h('div', { class: 'row' }, h('button', { class: 'btn primary', onclick: () => saveFile('cai-vncybereye-agent.cmd', text, 'application/octet-stream') }, 'Tải tệp ', h('code', {}, 'cai-vncybereye-agent.cmd'))),
              h('ol', { class: 'small agsteps' }, step(1, ['Chép tệp sang máy cần giám sát (', h('code', {}, 'USB'), ' hoặc thư mục chia sẻ). Một tệp dùng được cho nhiều máy; tên máy lấy theo tên máy tính.']),
                step(2, ['Bấm đúp vào tệp, chọn ', h('code', {}, 'Yes'), ' khi Windows hỏi quyền quản trị.']),
                step(3, ['Tệp tự tải bộ cài từ máy chủ VNCyberEye, kiểm mã ', h('code', {}, 'SHA-256'), ', cài, đăng ký và chờ agent kết nối. Máy đã có agent thì không cài lại.',
                  f.packs.size ? [' Sau đó bật gói bảo vệ đã chọn (chính sách ghi nhận của Windows, ghi nhận lệnh ', h('code', {}, 'PowerShell'), '); máy hiện "Đã cài" ở trang Bảo vệ hệ thống.'] : '']),
                step(4, 'Xoá tệp sau khi dùng: tệp có mật khẩu đăng ký agent.')),
              h('details', { class: 'mt' }, h('summary', {}, 'Xem nội dung tệp'), h('div', { class: 'cmd' }, h('pre', { raw: true }, text))));
          } else blocks.push(cmdBox('2. Dán vào ứng dụng Terminal của máy Mac (tài khoản quản trị)', macCmd(d, f)),
            h('p', { class: 'muted small' }, 'Tự chọn bộ cài theo bộ xử lý của máy Mac, kiểm mã ', h('code', {}, 'SHA-256'), ', cài và đăng ký bằng mật khẩu.'));
          put(out, blocks, h('p', { class: 'muted small mt' }, 'Sau khoảng 1 phút, máy mới xuất hiện ở trang Máy giám sát với trạng thái "Đang hoạt động". Máy cần tới được máy chủ VNCyberEye qua TCP 443 (tải bộ cài), 1514 và 1515 (gửi dữ liệu, đăng ký).'));
        };
        const inp = (label, key, attrs) => h('label', {}, label, h('input', Object.assign({ value: f[key], oninput: (e) => { f[key] = e.target.value; draw(); } }, attrs)));
        const drawOpts = () => {
          const linux = f.os === 'linux' || f.os === 'ssh';
          const osPacks = d.packs.filter(p => p.os === packOs(f.os));
          put(opts, inp('Địa chỉ máy chủ VNCyberEye (máy cài agent kết nối tới)', 'manager', { placeholder: 'ví dụ: 192.168.1.10 hoặc soc.congty.vn' }),
            inp('Địa chỉ web để tải bộ cài', 'url', { placeholder: 'https://192.168.1.10' }),
            f.os === 'ssh' ? h('label', {}, 'Danh sách máy (mỗi dòng một máy: ', h('code', {}, 'tai-khoan@dia-chi'), ' hoặc ', h('code', {}, 'dia-chi'), ')',
              h('textarea', { rows: 5, placeholder: 'admin@192.168.1.21\nadmin@192.168.1.22', oninput: (e) => { f.hosts = e.target.value; draw(); } }, f.hosts)) : null,
            osPacks.length ? h('fieldset', { class: 'ckset' }, h('legend', {}, 'Gói bảo vệ (bật luôn khi cài)'), h('div', { class: 'ckgrid' }, osPacks.map(p => has(p.group)
              ? h('label', { class: 'ckl' }, h('input', { type: 'checkbox', checked: f.packs.has(p.id), onchange: (e) => { if (e.target.checked) f.packs.add(p.id); else f.packs.delete(p.id); draw(); } }), ' ', p.title)
              : h('span', { class: 'ckl muted' }, p.title, ' — ', state.me.admin ? h('button', { class: 'btn', onclick: async (e) => {
                e.currentTarget.disabled = true;
                try { await api('pack', { method: 'POST', body: JSON.stringify({ id: p.id }) }); d = await api('enroll'); f.packs.add(p.id); toast('Đã bật gói ' + p.title + '.'); }
                catch (err) { toast(err.message); }
                drawOpts(); draw();
              } }, 'bật gói') : 'chưa bật')))) : null,
            h('fieldset', { class: 'ckset' }, h('legend', {}, 'Nhóm (máy mới tự vào các nhóm đã chọn)'), h('div', { class: 'ckgrid' }, d.groups.filter(g => !d.packs.some(p => p.group === g.name)).map(g => h('label', { class: 'ckl' },
              h('input', { type: 'checkbox', checked: f.groups.has(g.name), disabled: g.name === 'default', onchange: (e) => { if (e.target.checked) f.groups.add(g.name); else f.groups.delete(g.name); draw(); } }), ' ',
              raw(g.name), h('span', { class: 'muted small' }, g.name === 'default' ? ' (luôn có)' : g.count !== null && g.count !== undefined ? ` (${g.count} máy)` : ''))))),
            f.os === 'linux' || f.os === 'mac' ? inp('Tên máy (để trống = tên máy tính)', 'name', { placeholder: 'ví dụ: KETOAN-PC01' }) : null);
        };
        const pick = h('div', { class: 'os-pick', role: 'group', 'aria-label': 'Loại máy' }, AG_OS.map(([k, name]) =>
          h('button', { class: k === f.os ? 'on' : '', onclick: (e) => { f.os = k; for (const id of [...f.packs]) if (!d.packs.some(p => p.id === id && p.os === packOs(k))) f.packs.delete(id); pick.querySelectorAll('button').forEach(b => b.classList.toggle('on', b === e.currentTarget)); drawOpts(); draw(); } }, name)));
        put(view, h('div', { class: 'wizard' },
          h('div', { class: 'card' }, h('h2', {}, '1. Chọn loại máy cần giám sát'), pick, opts),
          h('div', { class: 'card' }, out)));
        drawOpts(); draw();
      }
    
      // ---------- Lỗ hổng ----------
      async function vulns(view) {
        const f = Object.assign({}, state.vf || {}); state.vf = null;
        const search = h('input', { type: 'search', placeholder: 'Tìm mã CVE, tên gói phần mềm, tên máy…', value: f.q || '', 'aria-label': 'Tìm lỗ hổng' });
        const sev = h('select', { 'aria-label': 'Mức độ' }, [['', 'Mọi mức độ'], ['Critical', 'Nghiêm trọng'], ['High', 'Cao'], ['Medium', 'Trung bình'], ['Low', 'Thấp']].map(([v, t]) => h('option', { value: v, selected: f.sev === v }, t)));
        const body = h('div');
        const load = async () => {
          const p = new URLSearchParams(); for (const [k, v] of Object.entries(f)) if (v) p.set(k, v);
          const d = await api('vulns?' + p);
          const chips = Object.entries({ agent: 'Máy', pkg: 'Gói' }).filter(([k]) => f[k]).map(([k, n]) => h('button', { class: 'chip', title: 'Bỏ lọc', onclick: () => { delete f[k]; load(); } }, n + ': ', raw(f[k]), ' ×'));
          const kpi = (k) => { const s = V.vulnSev(k); return h('button', { class: 'card kpi ' + s.key, onclick: () => { f.sev = k; sev.value = k; load(); } }, h('div', { class: 'l' }, s.name), h('div', { class: 'n' }, V.num(d.sev[k] || 0)), h('div', { class: 'h' }, k === 'Critical' ? 'vá ngay' : k === 'High' ? 'vá trong tuần' : 'lên kế hoạch vá')); };
          put(body,
            h('div', { class: 'grid g4' }, kpi('Critical'), kpi('High'), kpi('Medium'), kpi('Low')),
            h('div', { class: 'grid g3 mt' },
              card('Tỷ lệ theo mức độ', segBar([['Critical', 'crit'], ['High', 'high'], ['Medium', 'med'], ['Low', 'low']].map(([k, cls]) => ({ name: V.vulnSev(k).name, cls, n: d.sev[k] || 0,
                onclick: () => { f.sev = k; sev.value = k; load(); } })), 'Lỗ hổng theo mức độ'),
                h('p', { class: 'muted small mt' }, `${V.num(d.cves)} mã CVE khác nhau trên ${V.num(d.agents.length)} máy.`)),
              listCard('Máy có nhiều lỗ hổng', 'Máy', d.agents.map(x => [raw(host(x.name)), x.n, null, () => { f.agent = x.name; load(); }])),
              listCard('Gói phần mềm cần cập nhật', 'Gói', d.pkgs.map(x => [raw(x.name), x.n, null, () => { f.pkg = x.name; load(); }]))),
            h('div', { class: 'chips mt' }, chips),
            h('p', { class: 'muted small' }, d.total ? `${V.num(d.total)} lỗ hổng (${V.num(d.cves)} mã CVE khác nhau), sắp theo điểm nguy hiểm CVSS. Bấm một dòng để xem cách khắc phục.` : ''),
            h('div', { class: 'tablewrap' }, h('table', {}, h('thead', {}, h('tr', {}, ['Mức độ', 'Mã CVE', 'Điểm', 'Gói phần mềm', 'Phiên bản', 'Máy', 'Phát hiện'].map(t => h('th', {}, t)))),
              h('tbody', {}, d.items.length ? d.items.map(x => { const v = x.vulnerability || {}, s = V.vulnSev(v.severity);
                return h('tr', { class: 'click', tabindex: 0, onclick: () => vulnDrawer(x), onkeydown: (e) => { if (e.key === 'Enter') vulnDrawer(x); } },
                  h('td', {}, h('span', { class: 'lv ' + s.key }, s.name)), h('td', {}, h('b', { raw: true }, v.id)), h('td', { class: 'num' }, raw(v.score ? v.score.base : '')),
                  h('td', {}, raw(x.package && x.package.name)), h('td', {}, raw(x.package && x.package.version)), h('td', {}, raw(x.agent && host(x.agent.name))),
                  h('td', { class: 'time' }, v.detected_at ? V.ago(v.detected_at) : '')); })
                : h('tr', {}, h('td', { colspan: 7, class: 'empty' }, 'Không có lỗ hổng nào khớp bộ lọc.'))))));
        };
        const apply = () => { f.q = search.value.trim(); f.sev = sev.value; load(); };
        search.addEventListener('keydown', e => { if (e.key === 'Enter') apply(); }); sev.addEventListener('change', apply);
        put(view, h('div', { class: 'filters' }, search, sev, h('button', { class: 'btn primary', onclick: apply }, 'Lọc'),
          h('button', { class: 'btn', onclick: () => { for (const k of Object.keys(f)) delete f[k]; search.value = ''; sev.value = ''; load(); } }, 'Xoá bộ lọc')), body);
        await load();
      }
      function vulnDrawer(x) {
        const v = x.vulnerability || {}, s = V.vulnSev(v.severity);
        openDrawer();
        const ref = String(v.reference || '').split(',')[0].trim();
        put($('#d-body'), h('h2', { id: 'd-title' }, raw(v.id)),
          h('p', {}, h('span', { class: 'lv ' + s.key }, s.name), ' ', h('span', { class: 'muted' }, `Điểm CVSS ${v.score ? v.score.base : '?'} / 10`)),
          v.description ? h('p', { raw: true }, v.description) : null,
          h('div', { class: 'explain' }, h('h3', {}, 'Nên làm gì?'), h('ol', {},
            h('li', {}, 'Cập nhật gói ', h('b', { raw: true }, x.package && x.package.name), ' lên phiên bản mới nhất của nhà phát hành (ví dụ: ', h('code', {}, 'dnf upgrade'), ' hoặc ', h('code', {}, 'apt upgrade'), ').'),
            h('li', {}, 'Nếu chưa thể cập nhật ngay: hạn chế truy cập từ bên ngoài vào dịch vụ dùng gói này, theo dõi cảnh báo trên máy.'),
            h('li', {}, 'Sau khi cập nhật, lần quét tiếp theo sẽ tự gỡ lỗ hổng khỏi danh sách.'))),
          h('dl', { class: 'kv' }, h('dt', {}, 'Máy'), h('dd', {}, raw(x.agent && host(x.agent.name))),
            h('dt', {}, 'Gói phần mềm'), h('dd', {}, raw(`${x.package && x.package.name} ${x.package && x.package.version}`)),
            v.scanner && v.scanner.condition ? [h('dt', {}, 'Điều kiện'), h('dd', {}, raw(v.scanner.condition))] : null,
            h('dt', {}, 'Công bố'), h('dd', {}, v.published_at ? V.time(v.published_at, 'short') : '—'),
            h('dt', {}, 'Phát hiện trên máy'), h('dd', {}, v.detected_at ? V.time(v.detected_at) : '—'),
            /^https:\/\//.test(ref) ? [h('dt', {}, 'Tham khảo'), h('dd', {}, h('a', { href: ref, target: '_blank', rel: 'noopener noreferrer' }, 'Cơ sở dữ liệu lỗ hổng NVD ↗'))] : null));
      }
    
      // ---------- Cấu hình an toàn (SCA) ----------
      async function sca(view) {
        const d = await api('sca');
        const avg = d.items.length ? Math.round(d.items.reduce((t, x) => t + x.score, 0) / d.items.length) : 0;
        const fails = d.items.reduce((t, x) => t + x.fail, 0);
        put(view,
          h('p', { class: 'muted', style: 'margin-top:0' }, 'Hệ thống đối chiếu cấu hình từng máy với bộ tiêu chuẩn an toàn quốc tế (CIS Benchmark). Điểm càng cao càng an toàn; mỗi mục "chưa đạt" kèm cách sửa.'),
          h('div', { class: 'grid g4' },
            h('div', { class: 'card kpi ' + (avg >= 75 ? 'ok' : avg >= 50 ? 'med' : 'crit') }, h('div', { class: 'l' }, 'Điểm trung bình'), h('div', { class: 'n' }, avg + '%'), h('div', { class: 'h' }, 'mục tiêu: từ 75% trở lên')),
            h('div', { class: 'card kpi high' }, h('div', { class: 'l' }, 'Mục chưa đạt'), h('div', { class: 'n' }, V.num(fails)), h('div', { class: 'h' }, 'cộng trên mọi máy')),
            h('div', { class: 'card kpi low' }, h('div', { class: 'l' }, 'Máy đã quét'), h('div', { class: 'n' }, V.num(new Set(d.items.map(x => x.agent)).size)), h('div', { class: 'h' }, 'tự quét lại mỗi 12 giờ'))),
          h('div', { class: 'tablewrap mt' }, h('table', {}, h('thead', {}, h('tr', {}, ['Máy', 'Bộ tiêu chuẩn', 'Điểm', 'Đạt', 'Chưa đạt', 'Quét lúc', ''].map(t => h('th', {}, t)))),
            h('tbody', {}, d.items.length ? d.items.sort((a, b) => a.score - b.score).map(x => h('tr', { class: 'click', tabindex: 0, onclick: () => scaDrawer(x.agent, x.name, x.policy, x.title), onkeydown: (e) => { if (e.key === 'Enter') scaDrawer(x.agent, x.name, x.policy, x.title); } },
              h('td', {}, h('b', { raw: true }, x.name)), h('td', {}, raw(x.title)), h('td', {}, h('div', { class: 'score' }, h('b', {}, x.score + '%'), meter(x.score))),
              h('td', { class: 'num' }, V.num(x.pass)), h('td', { class: 'num' }, h('b', {}, V.num(x.fail))), h('td', { class: 'time' }, x.end ? V.ago(x.end) : '—'),
              h('td', {}, h('span', { class: 'link' }, 'Xem mục chưa đạt'))))
              : h('tr', {}, h('td', { colspan: 7, class: 'empty' }, 'Chưa có kết quả quét nào.'))))));
      }
      async function scaDrawer(agent, name, policy, title) {
        const box = $('#d-body'); openDrawer();
        box.replaceChildren(h('p', { class: 'muted' }, 'Đang tải…'));
        let d; try { d = await api(`sca/checks?agent=${encodeURIComponent(agent)}&policy=${encodeURIComponent(policy)}`); } catch (e) { box.replaceChildren(h('p', { class: 'err' }, e.message)); return; }
        put(box, h('h2', { id: 'd-title' }, 'Mục chưa đạt trên ', raw(name)), h('p', { class: 'muted' }, raw(title)),
          h('p', {}, `${V.num(d.items.length)} mục cần sửa. Nội dung kiểm tra lấy nguyên văn từ bộ tiêu chuẩn CIS (tiếng Anh).`),
          d.items.map(c => h('details', { class: 'card', style: 'margin:8px 0;padding:10px 14px' },
            h('summary', {}, h('span', { raw: true }, c.title)),
            c.rationale ? h('p', {}, h('b', {}, 'Vì sao: '), h('span', { raw: true }, c.rationale)) : null,
            c.remediation ? h('p', {}, h('b', {}, 'Cách sửa: '), h('span', { raw: true }, c.remediation)) : null)));
      }
    
      // ---------- Quy tắc phát hiện ----------
      // Bộ quy tắc = gốc Wazuh (ruleset/rules, cập nhật theo phiên bản) + của VNCyberEye (etc/rules). Sửa được local_rules.xml; các tệp còn lại quản lý trong mã nguồn.
      async function rulesPage(view) {
        const f = { q: '', min: '0', src: '' };
        let off = 0, items = [];
        const q = h('input', { type: 'search', placeholder: 'Tìm theo mã, mô tả, nhóm… (phím /)', 'aria-label': 'Tìm quy tắc', onkeydown: (e) => { if (e.key === 'Enter') { f.q = q.value; load(true); } } });
        const lv = h('select', { 'aria-label': 'Mức tối thiểu', onchange: () => { f.min = lv.value; load(true); } },
          [['0', 'Mọi mức'], ['7', 'Từ Trung bình (7+)'], ['12', 'Từ Cao (12+)'], ['15', 'Nghiêm trọng (15)']].map(([v, t]) => h('option', { value: v }, t)));
        const src = h('select', { 'aria-label': 'Nguồn quy tắc', onchange: () => { f.src = src.value; load(true); } },
          [['', 'Mọi nguồn'], ['rieng', 'Của VNCyberEye và đơn vị'], ['goc', 'Gốc của Wazuh']].map(([v, t]) => h('option', { value: v }, t)));
        const filesBox = h('div'), list = h('div');
        state.keys = { '/': () => q.focus() };
        put(view,
          h('p', { class: 'muted', style: 'margin-top:0' }, 'Quy tắc quyết định log nào thành cảnh báo và ở mức nào. Bộ gốc của Wazuh tự cập nhật theo phiên bản; quy tắc riêng của đơn vị đặt trong tệp tuỳ chỉnh. Sửa xong hệ thống tự kiểm tra rồi nạp lại ngay, không phải khởi động lại.'),
          filesBox,
          h('div', { class: 'filters mt' }, q, lv, src, h('button', { class: 'btn primary', onclick: () => { f.q = q.value; load(true); } }, 'Lọc')),
          list);
        async function load(reset) {
          if (reset) { off = 0; items = []; }
          const p = new URLSearchParams({ offset: off }); for (const [k, v] of Object.entries(f)) if (v && v !== '0') p.set(k, v);
          const d = await api('rules?' + p);
          items = items.concat(d.items); off = items.length;
          if (reset || !filesBox.childElementCount) put(filesBox, ruleFiles(d));
          put(list, h('p', { class: 'muted small' }, `${V.num(d.total)} quy tắc khớp bộ lọc, mức cao xếp trước. Bấm một dòng để xem chi tiết.`),
            h('div', { class: 'tablewrap' }, h('table', {}, h('thead', {}, h('tr', {}, ['Mã', 'Mức độ', 'Mô tả', 'Nhóm', 'Tệp'].map(t => h('th', {}, t)))),
              h('tbody', {}, items.length ? items.map(r => h('tr', { class: 'click', tabindex: 0, onclick: () => ruleDrawer(r), onkeydown: (e) => { if (e.key === 'Enter') ruleDrawer(r); } },
                h('td', { class: 'num' }, r.id), h('td', {}, lvBadge(r.level)), h('td', { class: 'desc' }, raw(r.description), r.status === 'disabled' ? h('span', { class: 'muted' }, ' (đang tắt)') : null),
                h('td', { class: 'nowrap' }, raw(r.groups.slice(0, 3).join(', '))), h('td', { class: 'nowrap' }, raw(r.filename), r.dir === 'etc/rules' ? h('span', { class: 'muted small' }, ' · tuỳ chỉnh') : null)))
                : h('tr', {}, h('td', { colspan: 5, class: 'empty' }, 'Không có quy tắc nào khớp.'))))),
            items.length < d.total ? h('div', { class: 'more' }, h('button', { class: 'btn', onclick: () => load(false) }, 'Xem thêm 50 quy tắc')) : null);
        }
        await load(true);
      }
      function ruleFiles(d) {
        return card(['Tệp quy tắc tuỳ chỉnh', h('span', { class: 'muted' }, 'thư mục ', h('code', {}, raw('etc/rules')), ' trên máy chủ Wazuh')],
          h('ul', { class: 'list' }, d.files.map(x => h('li', {},
            h('span', { class: 't' }, h('code', {}, raw(x.name)), ' ', x.editable ? h('span', { class: 'lv ok' }, 'Sửa được trên giao diện') : x.code ? h('span', { class: 'muted small' }, 'quản lý trong mã nguồn VNCyberEye: ', h('code', {}, raw(x.code))) : null),
            h('button', { class: 'btn', onclick: () => xmlEditor('rule', x.name) }, x.editable && d.admin ? 'Sửa' : 'Xem')))),
          d.admin ? null : h('p', { class: 'muted small' }, 'Chỉ quản trị viên sửa được quy tắc.'));
      }
      function ruleDrawer(r) {
        const box = $('#d-body'); openDrawer();
        const det = Object.entries(r.details || {});
        put(box, h('h2', { id: 'd-title' }, 'Quy tắc ', r.id), h('p', {}, lvBadge(r.level), ' ', h('span', { raw: true }, r.description)),
          h('dl', { class: 'kv' }, h('dt', {}, 'Mức'), h('dd', {}, r.level + '/15'), h('dt', {}, 'Tệp'), h('dd', {}, raw(r.dir + '/' + r.filename)),
            h('dt', {}, 'Trạng thái'), h('dd', {}, r.status === 'enabled' ? 'Đang bật' : 'Đang tắt'),
            h('dt', {}, 'Nhóm'), h('dd', {}, raw(r.groups.join(', ') || '—')), h('dt', {}, 'MITRE ATT&CK'), h('dd', {}, raw(r.mitre.join(', ') || '—'))),
          det.length ? [h('h3', {}, 'Điều kiện khớp'), h('pre', { raw: true }, det.map(([k, v]) => k + ': ' + (typeof v === 'string' ? v : JSON.stringify(v))).join('\n'))] : null,
          h('div', { class: 'actions' }, h('button', { class: 'btn primary', onclick: () => { close(); go('canh-bao', { rule: r.id, min: 0 }); } }, 'Xem cảnh báo của quy tắc này')));
      }
    
      // trình sửa XML dùng chung (quy tắc / cấu hình nhóm): chỉ quản trị viên; Wazuh tự kiểm tra, lỗi thì giữ bản cũ; có lịch sử để khôi phục
      async function xmlEditor(kind, name, onSaved) {
        const box = $('#d-body'); openDrawer();
        put(box, h('p', { class: 'muted' }, 'Đang tải…'));
        let d, hist;
        try {
          d = await api(kind === 'rule' ? 'rules/file?name=' + encodeURIComponent(name) : 'group?name=' + encodeURIComponent(name));
          hist = await api(`config/history?kind=${kind}&name=${encodeURIComponent(name)}`).catch(() => ({ items: [] }));
        } catch (e) { put(box, h('p', { class: 'err' }, e.message)); return; }
        const title = kind === 'rule' ? ['Tệp quy tắc ', h('code', {}, raw(name))] : ['Cấu hình nhóm ', h('code', {}, raw(name))];
        const ta = h('textarea', { class: 'xml', spellcheck: 'false', 'aria-label': 'Nội dung XML', readonly: !d.editable });
        ta.value = d.content || '';
        const msg = h('p', { class: 'err', role: 'status' });
        const save = h('button', { class: 'btn primary', onclick: async () => {
          save.disabled = true; msg.className = 'muted'; msg.textContent = 'Đang gửi để Wazuh kiểm tra…';
          try {
            const r = await api(kind === 'rule' ? 'rules/file' : 'group', { method: 'POST', body: JSON.stringify({ name, content: ta.value }) });
            msg.className = 'ok-t';
            msg.textContent = kind === 'rule' ? (r.reloaded ? 'Đã lưu và nạp lại bộ quy tắc. Log mới từ giờ được xét theo quy tắc mới.' : 'Đã lưu, nhưng chưa nạp lại được bộ quy tắc: vào Tình trạng hệ thống hoặc khởi động lại manager.')
              : 'Đã lưu. Các máy trong nhóm tự nhận cấu hình mới trong vài phút.';
            if (r.logged === false) msg.textContent += ' (Chưa ghi được lịch sử phiên bản.)';
            toast('Đã lưu ' + name); if (onSaved) onSaved();
          } catch (e) { msg.className = 'err'; msg.textContent = e.message; }
          finally { save.disabled = false; }
        } }, kind === 'rule' ? 'Kiểm tra, lưu và áp dụng' : 'Kiểm tra và lưu');
        put(box, h('h2', { id: 'd-title' }, ...title),
          d.code ? h('div', { class: 'banner warn' }, h('span', {}, 'Tệp này quản lý trong mã nguồn VNCyberEye (', h('code', {}, d.code), '), triển khai bằng deploy-update.sh sau khi chạy bộ kiểm thử. Sửa ở đó để không bị ghi đè.')) : null,
          !d.editable && !d.code ? h('p', { class: 'muted' }, 'Chỉ quản trị viên sửa được.') : null,
          d.editable ? h('p', { class: 'muted small' }, kind === 'rule' ? 'Mã quy tắc riêng dùng dải 100000–120000. Wazuh kiểm tra cú pháp và chạy thử; nếu lỗi, bản đang chạy được giữ nguyên.'
            : 'Wazuh kiểm tra cú pháp trước khi nhận; nếu lỗi, bản đang chạy được giữ nguyên.') : null,
          ta, d.editable ? h('div', { class: 'actions' }, save) : null, msg,
          hist.items.length ? [h('h3', {}, 'Lịch sử sửa'), h('ul', { class: 'list' }, hist.items.map(x => h('li', {},
            h('span', { class: 't' }, V.time(x.ts, 'short'), ' · ', raw(x.user)),
            d.editable ? h('button', { class: 'link', onclick: () => { ta.value = x.before || ''; msg.className = 'muted'; msg.textContent = 'Đã nạp bản TRƯỚC lần sửa này vào ô trên. Bấm lưu để khôi phục.'; ta.focus(); } }, 'Lấy bản trước lần sửa này') : null)))] : null);
      }
    
      // ---------- Chính sách AI (CyberEye-aiguard, nhóm máy ai-guard) ----------
      // Quản trị viên ký chính sách trên MÁY CỦA MÌNH (khoá bí mật không lên máy chủ), tải lên tệp .yml + .sig; máy chủ kiểm chữ ký rồi mới áp dụng.
      const AI_MODE = { audit: ['Chỉ giám sát', 'low', 'phát hiện và báo cáo, không chặn'], restricted: ['Hạn chế', 'med', 'dừng công cụ trong danh sách cấm'],
        strict: ['Nghiêm ngặt', 'high', 'chỉ công cụ được phép mới được chạy'] };
      const AI_SIG = { hop_le: ['Hợp lệ', 'ok', 'Chữ ký khớp khoá của đơn vị; máy trạm áp dụng đầy đủ.'], khong_khop: ['Không khớp', 'crit', 'Nội dung bị sửa sau khi ký hoặc ký bằng khoá khác: máy trạm tự chuyển về Chỉ giám sát.'],
        thieu_chu_ky: ['Thiếu chữ ký', 'high', 'Không có tệp .sig: máy trạm có khoá nhúng sẽ chỉ giám sát.'], sai_dinh_dang: ['Chữ ký sai định dạng', 'high', ''],
        chua_co_khoa: ['Chưa kiểm được', 'med', 'Máy chủ chưa cấu hình khoá công khai AIGUARD_PUBKEY.'], khoa_sai: ['Chưa kiểm được', 'med', 'Khoá công khai AIGUARD_PUBKEY sai định dạng.'] };
      const AI_ACT = { log: 'Chỉ ghi nhận', alert: 'Ghi nhận và cảnh báo', kill_process: 'Dừng tiến trình đang đọc', kill_agent: 'Dừng cả AI Agent' };
      const AI_PRIV = { none: 'Giữ nguyên (không che)', minimal: 'Chỉ tên chương trình và tên cờ (không lộ nội dung yêu cầu)', masked: 'Giữ nguyên nhưng che bí mật, cắt ngắn' };
      const b64 = (buf) => { let s = ''; const u = new Uint8Array(buf); for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode.apply(null, u.subarray(i, i + 0x8000)); return btoa(s); };
      // ---------- Khoá ký của đơn vị: ở TRÌNH DUYỆT quản trị viên, không bao giờ gửi lên máy chủ ----------
      // Tệp aiguard-policy.key (do "cybereye-aiguard keygen" tạo) = base64 của seed Ed25519 32 byte. Nhập thành CryptoKey KHÔNG xuất ra được;
      // "nhớ khoá" = cất CryptoKey đó trong IndexedDB của trình duyệt này (mã trang dùng để ký được, nhưng không đọc lại được khoá).
      const ORGKEY = {
        db: () => new Promise((ok, no) => { const r = indexedDB.open('vce-aiguard', 1); r.onupgradeneeded = () => r.result.createObjectStore('k'); r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); }),
        async op(mode, fn) { const db = await this.db(); return new Promise((ok, no) => { const t = db.transaction('k', mode), q = fn(t.objectStore('k')); t.oncomplete = () => ok(q && q.result); t.onerror = () => no(t.error); }); },
        get() { return this.op('readonly', st => st.get('org')).catch(() => null); },
        put(v) { return this.op('readwrite', st => st.put(v, 'org')); },
        del() { return this.op('readwrite', st => st.delete('org')).catch(() => null); },
      };
      const unb64 = (t) => Uint8Array.from(atob(t), c => c.charCodeAt(0));
      const canSign = () => !!(window.isSecureContext && window.crypto && crypto.subtle);
      const fpOf = async (pubB64) => [...new Uint8Array(await crypto.subtle.digest('SHA-256', unb64(pubB64)))].slice(0, 8).map(x => x.toString(16).padStart(2, '0')).join('');
      async function importOrgKey(text, pubB64) {
        let seed;
        try { seed = unb64(String(text).trim()); } catch (e) { seed = null; }
        if (!seed || seed.length !== 32) throw new Error('Tệp khoá không đúng định dạng: cần tệp .key do lệnh "cybereye-aiguard keygen" tạo (base64 của 32 byte).');
        const der = new Uint8Array(48); der.set([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]); der.set(seed, 16);
        let key;
        try { key = await crypto.subtle.importKey('pkcs8', der, { name: 'Ed25519' }, false, ['sign']); }
        catch (e) { throw new Error('Trình duyệt này chưa hỗ trợ ký Ed25519. Dùng bản mới của Chrome, Edge, Firefox hoặc Safari.'); }
        seed.fill(0); der.fill(0);
        // kiểm khoá bí mật có đúng cặp với khoá công khai của máy chủ không (ký thử rồi kiểm)
        const probe = crypto.getRandomValues(new Uint8Array(32)), sig = await crypto.subtle.sign('Ed25519', key, probe);
        const pub = await crypto.subtle.importKey('raw', unb64(pubB64), { name: 'Ed25519' }, false, ['verify']);
        if (!(await crypto.subtle.verify('Ed25519', pub, sig, probe))) throw new Error('Khoá này không khớp khoá công khai của máy chủ (AIGUARD_PUBKEY). Chọn đúng khoá của đơn vị.');
        return { key, pub: pubB64, fp: await fpOf(pubB64) };
      }
      const signWith = async (k, bytes) => b64(await crypto.subtle.sign('Ed25519', k.key, bytes));
    
      // ---------- Biểu mẫu chính sách AI ----------
      const AI_CAT = { 'cli-agent': 'Trợ lý AI dòng lệnh', 'ide-agent': 'AI trong trình soạn mã', 'desktop-app': 'Ứng dụng AI trên máy tính', 'local-llm': 'Mô hình AI chạy trên máy' };
      const TOOL_ST = [['allow', 'Cho phép'], ['none', 'Theo chế độ'], ['deny', 'Cấm']];
      // kết quả thực tế với một công cụ: theo agent (policy.go decide): cho phép → ghi nhận; cấm → cảnh báo (giám sát) / chặn; chưa xếp → chặn chỉ khi nghiêm ngặt
      const toolEffect = (st, mode) => st === 'allow' ? ['Được dùng', 'ok'] : st === 'deny' ? (mode === 'audit' ? ['Cảnh báo', 'med'] : ['Bị chặn', 'crit']) : (mode === 'strict' ? ['Bị chặn', 'crit'] : ['Cảnh báo', 'med']);
      function aiPolicyEditor(view, d, onDone) {
        const ed = d.editor, f = JSON.parse(JSON.stringify(ed.form)), cat = ed.catalog;
        const name = (id) => (cat.find(x => x.id === id) || { name: id }).name;
        const toolsBox = h('div'), profBox = h('div'), review = h('div', { role: 'status' });
        const seg = (label, opts, cur, on) => h('div', { class: 'seg sm', role: 'radiogroup', 'aria-label': label }, opts.map(([v, t]) => h('button', { type: 'button', role: 'radio', 'aria-checked': String(v === cur), class: v === cur ? 'on' : '', onclick: () => on(v) }, t)));
        const drawTools = () => put(toolsBox, Object.entries(AI_CAT).concat([['', 'Khác']]).map(([c, ct]) => {
          const xs = cat.filter(x => (x.category || '') === c || (!c && !AI_CAT[x.category]));
          return xs.length ? h('div', { class: 'tablewrap flat' }, h('table', { class: 'tools' }, h('thead', {}, h('tr', {}, h('th', {}, ct), h('th', {}, 'Hãng'), h('th', {}, 'Quy định'), h('th', {}, 'Kết quả với chế độ chung'))),
            h('tbody', {}, xs.map(x => { const st = f.tools[x.id] || 'none', [ef, cls] = toolEffect(st, f.mode);
              return h('tr', {}, h('td', { raw: true }, x.name), h('td', { class: 'muted', raw: true }, x.vendor), h('td', {}, seg('Quy định cho ' + x.id, TOOL_ST, st, (v) => { if (v === 'none') delete f.tools[x.id]; else f.tools[x.id] = v; drawTools(); })),
                h('td', {}, h('span', { class: 'lv ' + cls }, ef))); })))) : null;
        }), f.extra && (f.extra.allow.length || f.extra.deny.length) ? h('p', { class: 'muted small' }, 'Ngoài danh mục (giữ nguyên, sửa bằng tệp): ',
          f.extra.allow.map(x => h('code', { raw: true }, x + ' (cho phép) '))) : null);
        const toolPick = (label, arr) => h('details', { class: 'tpick' }, h('summary', {}, label, arr.length ? ': ' + arr.map(name).join(', ') : ''), h('div', { class: 'ckgrid' }, cat.map(x => h('label', { class: 'ckl' },
          h('input', { type: 'checkbox', checked: arr.includes(x.id), onchange: (e) => { if (e.target.checked) arr.push(x.id); else arr.splice(arr.indexOf(x.id), 1); } }), ' ', raw(x.name)))));
        const drawProfiles = () => put(profBox, f.profiles.length ? f.profiles.map((p, i) => h('div', { class: 'prof' },
          h('div', { class: 'prof-h' }, h('b', {}, `Ưu tiên ${i + 1}`),
            h('button', { class: 'ibtn', title: 'Lên trên', 'aria-label': 'Đưa hồ sơ lên trên', disabled: i === 0, onclick: () => { f.profiles.splice(i - 1, 0, f.profiles.splice(i, 1)[0]); drawProfiles(); } }, '↑'),
            h('button', { class: 'ibtn', title: 'Xuống dưới', 'aria-label': 'Đưa hồ sơ xuống dưới', disabled: i === f.profiles.length - 1, onclick: () => { f.profiles.splice(i + 1, 0, f.profiles.splice(i, 1)[0]); drawProfiles(); } }, '↓'),
            h('button', { class: 'link', onclick: () => { f.profiles.splice(i, 1); drawProfiles(); } }, 'Bỏ hồ sơ')),
          h('div', { class: 'form' },
            h('label', {}, 'Tên hồ sơ', h('input', { value: p.name, placeholder: 'ví dụ: ke-toan', maxlength: 64, spellcheck: 'false', oninput: (e) => { p.name = e.target.value.trim(); } })),
            h('label', {}, 'Áp cho máy', h('input', { value: p.hosts.join(', '), placeholder: 'KT-PC07, KT-*', spellcheck: 'false', oninput: (e) => { p.hosts = e.target.value.split(',').map(x => x.trim()).filter(Boolean); } })),
            h('label', {}, 'Chế độ', h('select', { onchange: (e) => { p.mode = e.target.value; } }, [['', 'Theo chế độ chung']].concat(Object.entries(AI_MODE).map(([k, v]) => [k, v[0]])).map(([k, t]) => h('option', { value: k, selected: k === (p.mode || '') }, t))))),
          h('div', { class: 'grid g2' }, toolPick('Cho phép thêm', p.allow), toolPick('Cấm thêm', p.deny))))
          : h('p', { class: 'muted small' }, 'Chưa có hồ sơ riêng: mọi máy dùng chế độ chung.'));
        const modeCards = h('div', { class: 'grid g3 modes', role: 'radiogroup', 'aria-label': 'Chế độ chung' });
        const drawModes = () => put(modeCards, Object.entries(AI_MODE).map(([k, [t, cls, hint]]) => h('button', { type: 'button', role: 'radio', 'aria-checked': String(f.mode === k), class: 'card mode ' + (f.mode === k ? 'on' : ''),
          onclick: () => { f.mode = k; drawModes(); drawTools(); } }, h('span', { class: 'lv ' + cls }, t), h('span', { class: 'small' }, hint))));
        const ck = (label, get, set) => h('label', { class: 'ckl' }, h('input', { type: 'checkbox', checked: get(), onchange: (e) => set(e.target.checked) }), ' ' + label);
        const sel = (label, opts, get, set) => h('label', {}, label, h('select', { onchange: (e) => set(e.target.value) }, opts.map(k => h('option', { value: k, selected: get() === k }, AI_ACT[k] || k))));
        const paths = h('textarea', { rows: 5, spellcheck: 'false', 'aria-label': 'Thư mục mật', placeholder: '{home}/Documents/Mat\nD:/HoSoMat\n//fileserver/mat' }, f.data.paths.join('\n'));
        const keyBox = h('div');
        // ---- bước 2: xem lại thay đổi, ký, áp dụng ----
        const doReview = async () => {
          f.data.paths = paths.value.split('\n').map(x => x.trim()).filter(Boolean);
          put(review, h('p', { class: 'muted' }, 'Đang dựng bản chính sách…'));
          let dr;
          try { dr = await api('ai-policy/draft', { method: 'POST', body: JSON.stringify({ form: f }) }); }
          catch (e) { put(review, h('div', { class: 'banner warn', role: 'alert' }, e.message)); return; }
          const bytes = unb64(dr.policy), msg = h('div', { role: 'status' });
          const apply = async (k) => {
            put(msg, h('p', { class: 'muted' }, 'Đang ký và gửi…'));
            try {
              const sig = await signWith(k, bytes);
              const r = await api('ai-policy', { method: 'POST', body: JSON.stringify({ policy: dr.policy, sig, base: dr.base }) });
              toast('Đã áp dụng chính sách AI ' + r.version + '. Các máy trong nhóm nhận trong vài phút.'); onDone();
            } catch (e) { put(msg, h('div', { class: 'banner warn', role: 'alert' }, e.message)); }
          };
          const dl = h('a', { class: 'btn', href: URL.createObjectURL(new Blob([bytes], { type: 'text/yaml' })), download: 'aiguard-policy.yml' }, 'Tải bản chưa ký');
          let signer;
          if (!canSign()) signer = h('div', { class: 'banner warn', role: 'alert' }, h('span', {}, 'Trang đang mở qua HTTP thường nên trình duyệt không cho ký số. Mở VNCyberEye qua HTTPS để ký ngay tại đây; hoặc tải bản chưa ký, ký bằng ',
            h('code', {}, 'cybereye-aiguard sign'), ' rồi tải lên ở mục "Nâng cao" bên dưới.'));
          else {
            const k = await ORGKEY.get();
            if (k && k.pub === d.pub) signer = h('div', { class: 'actions' }, h('button', { class: 'btn primary', onclick: () => apply(k) }, 'Ký và áp dụng'),
              h('span', { class: 'muted small' }, 'Ký bằng khoá đã nhớ trên trình duyệt này · vân tay ', h('code', { raw: true }, k.fp)));
            else {
              const file = h('input', { type: 'file', accept: '.key', 'aria-label': 'Tệp khoá bí mật' });
              const remember = h('input', { type: 'checkbox', checked: true });
              signer = h('div', {}, h('div', { class: 'filters' }, h('label', { class: 'small' }, 'Khoá của đơn vị (', h('code', {}, 'aiguard-policy.key'), ') ', file),
                h('label', { class: 'ckl' }, remember, ' Nhớ khoá trên trình duyệt này (chỉ trên máy quản trị riêng)'),
                h('button', { class: 'btn primary', onclick: async () => {
                  if (!file.files[0]) { put(msg, h('div', { class: 'banner warn', role: 'alert' }, 'Chọn tệp khoá của đơn vị.')); return; }
                  try { const k2 = await importOrgKey(await file.files[0].text(), d.pub); file.value = ''; if (remember.checked) await ORGKEY.put(k2); await apply(k2); }
                  catch (e) { put(msg, h('div', { class: 'banner warn', role: 'alert' }, e.message)); }
                } }, 'Ký và áp dụng')),
                h('p', { class: 'muted small' }, 'Khoá chỉ dùng trong trình duyệt để ký, không gửi lên máy chủ. Máy chủ và từng máy trạm kiểm chữ ký bằng khoá công khai.'));
            }
          }
          put(review, h('div', { class: 'xl-box' }, h('b', {}, `Phiên bản mới ${dr.version} · ${dr.changes.length} thay đổi`),
            h('ul', { class: 'plain changes' }, dr.changes.map(c => h('li', { raw: true }, c))),
            (dr.warnings || []).length ? h('div', { class: 'banner warn', role: 'alert' }, h('span', {}, dr.warnings.map(w => h('div', { raw: true }, w)))) : null, signer, h('div', { class: 'actions', style: 'margin:0' }, dl), msg));
          review.scrollIntoView({ block: 'nearest' });
        };
        drawModes(); drawTools(); drawProfiles();
        put(view, h('div', { class: 'aipe' },
          h('p', { class: 'muted' }, ed.from === 'mau' ? 'Nhóm chưa có chính sách: bắt đầu từ bản mẫu. ' : 'Đang sửa trên bản đang áp dụng. ',
            'Phần kỹ thuật (danh mục nhận diện công cụ, tên miền AI, chu kỳ quét) giữ nguyên. Lưu xong máy chủ tăng phiên bản, bạn xem lại thay đổi rồi ký.'),
          h('div', { class: 'card' }, h('h2', {}, '1. Chế độ chung'), modeCards),
          h('div', { class: 'card mt' }, h('h2', {}, '2. Công cụ AI'), h('p', { class: 'muted small' }, '"Theo chế độ": Chỉ giám sát và Hạn chế thì cảnh báo; Nghiêm ngặt thì chặn.'), toolsBox),
          h('div', { class: 'card mt' }, h('h2', {}, '3. Hồ sơ riêng theo máy'), h('p', { class: 'muted small' }, 'Máy khớp hồ sơ nào đầu tiên (theo thứ tự ưu tiên) thì dùng hồ sơ đó. Ghi tên máy, hoặc tiền tố kèm dấu * (ví dụ KT-* là mọi máy tên bắt đầu bằng KT-).'),
            profBox, h('div', { class: 'actions' }, h('button', { class: 'btn', onclick: () => { f.profiles.push({ name: '', hosts: [], mode: '', allow: [], deny: [] }); drawProfiles(); profBox.querySelector('.prof:last-child input').focus(); } }, icon('plus'), 'Thêm hồ sơ'))),
          h('div', { class: 'grid g2 mt' },
            h('div', { class: 'card' }, h('h2', {}, '4. Người dùng và mạng'),
              ck('Hiện thông báo cho người dùng khi công cụ AI bị chặn hoặc bị cảnh báo', () => f.notify, (v) => { f.notify = v; }),
              ck('Theo dõi kết nối tới dịch vụ AI', () => f.network.enabled, (v) => { f.network.enabled = v; }),
              h('div', { class: 'form mt' }, sel('Trình duyệt vào trang AI', ['log', 'alert'], () => f.network.web_ai, (v) => { f.network.web_ai = v; }),
                sel('Chương trình lạ gọi API AI', ['log', 'alert'], () => f.network.unknown_client, (v) => { f.network.unknown_client = v; }))),
            h('div', { class: 'card' }, h('h2', {}, '5. Bảo vệ tài liệu mật'),
              ck('Bật bảo vệ tài liệu mật', () => f.data.enabled, (v) => { f.data.enabled = v; }),
              ck('Tự quét tìm tài liệu mật mỗi ngày', () => f.data.scan, (v) => { f.data.scan = v; }),
              h('div', { class: 'form mt' }, sel('Khi công cụ AI đọc tài liệu mật', ['alert', 'kill_process', 'kill_agent'], () => f.data.on_access, (v) => { f.data.on_access = v; })),
              h('label', { class: 'small muted', style: 'display:block;margin-top:12px' }, 'Thư mục mật (mỗi dòng một thư mục; ', h('code', {}, '{home}'), ' là thư mục của người dùng)'), paths)),
          h('div', { class: 'actions mt' }, h('button', { class: 'btn primary', onclick: doReview }, 'Xem lại thay đổi'), h('button', { class: 'btn', onclick: onDone }, 'Huỷ')),
          review, keyBox));
      }
    
      const toolChips = (xs, empty) => (xs && xs.length ? h('div', { class: 'chips' }, xs.map(x => h('span', { class: 'chip', raw: true }, x))) : h('p', { class: 'muted small' }, empty));
      async function aiPolicyPage(view) {
        const [d, hist] = await Promise.all([api('ai-policy'), api('config/history?kind=ai-policy&name=ai-guard').catch(() => ({ items: [] }))]);
        const s = d.summary, admin = state.me.admin;
        const modeBadge = (m) => { const x = AI_MODE[m]; return x ? h('span', { class: 'lv ' + x[1] }, x[0]) : h('span', { class: 'lv low', raw: true }, m || '—'); };
        const sig = AI_SIG[d.signature] || AI_SIG.chua_co_khoa;
        const agents = d.agents || [];
        const got = agents.filter(a => a.guard && a.guard.hash && a.guard.hash === d.sha256).length;
        // ---- áp dụng chính sách mới (chỉ quản trị viên) ----
        const fPol = h('input', { type: 'file', accept: '.yml,.yaml', 'aria-label': 'Tệp chính sách' });
        const fSig = h('input', { type: 'file', accept: '.sig', 'aria-label': 'Tệp chữ ký' });
        const msg = h('div', { role: 'status' }), confirmBox = h('div');
        async function send(policyB64, sigText, force) {
          put(msg, h('p', { class: 'muted' }, 'Đang kiểm chữ ký…')); put(confirmBox);
          try {
            const r = await api('ai-policy', { method: 'POST', body: JSON.stringify({ policy: policyB64, sig: sigText, force: !!force }) });
            toast('Đã áp dụng chính sách AI ' + r.version);
            await route();
          } catch (e) {
            put(msg, h('div', { class: 'banner warn', role: 'alert' }, e.message));
            if (/không mới hơn/.test(e.message)) put(confirmBox, h('div', { class: 'xl-box' }, h('b', {}, 'Áp dụng bản không mới hơn?'),
              h('span', {}, 'Chỉ làm khi bạn chủ động quay về chính sách cũ. Mọi máy trong nhóm sẽ nhận bản này trong vài phút.'),
              h('div', { class: 'actions' }, h('button', { class: 'btn danger', onclick: () => send(policyB64, sigText, true) }, 'Vẫn áp dụng'), h('button', { class: 'btn', onclick: () => { put(confirmBox); put(msg); } }, 'Huỷ'))));
          }
        }
        const upload = async () => {
          if (!fPol.files[0] || !fSig.files[0]) { put(msg, h('div', { class: 'banner warn', role: 'alert' }, 'Chọn đủ hai tệp: chính sách và chữ ký đi kèm.')); return; }
          if (fPol.files[0].size > 256 * 1024 || fSig.files[0].size > 200) { put(msg, h('div', { class: 'banner warn', role: 'alert' }, 'Tệp quá lớn: chính sách tối đa 256 KB, chữ ký tối đa 200 byte.')); return; }
          await send(b64(await fPol.files[0].arrayBuffer()), (await fSig.files[0].text()).trim(), false);
        };
        const keyBanner = d.key && d.key.error ? h('div', { class: 'banner warn', role: 'alert' }, h('span', {}, d.key.error === 'khoa_sai'
          ? ['Khoá công khai ', h('code', {}, 'AIGUARD_PUBKEY'), ' sai định dạng. Máy chủ chưa kiểm được chữ ký nên chưa nhận chính sách mới.']
          : ['Máy chủ chưa có khoá công khai (', h('code', {}, 'AIGUARD_PUBKEY'), ') nên chưa kiểm được chữ ký và chưa nhận chính sách mới. Cách tạo khoá: xem mục "Cách ký chính sách" bên dưới.'])) : null;
        const steps = h('details', {}, h('summary', {}, 'Cách ký chính sách'),
          h('ol', { class: 'steps' },
            h('li', {}, 'Lần đầu, trên máy quản trị (không phải máy chủ): ', h('code', {}, 'cybereye-aiguard keygen aiguard-policy'), '. Giữ ', h('code', {}, 'aiguard-policy.key'), ' bí mật, ngoại tuyến. Đặt nội dung ', h('code', {}, 'aiguard-policy.pub'),
              ' vào biến ', h('code', {}, 'AIGUARD_PUBKEY'), ' của máy chủ, rồi dựng lại CyberEye-aiguard có nhúng khoá: ', h('code', {}, 'ai-guard/build.sh <khoá công khai>'), '.'),
            h('li', {}, 'Sửa ', h('code', {}, 'aiguard-policy.yml'), ', tăng ', h('code', {}, 'version'), ' (ví dụ 2026.12.13-1).'),
            h('li', {}, 'Ký: ', h('code', {}, 'cybereye-aiguard sign aiguard-policy.key aiguard-policy.yml'), ' (lệnh kiểm tra cú pháp trước khi ký) → tạo ', h('code', {}, 'aiguard-policy.yml.sig'), '.'),
            h('li', {}, 'Tải cả hai tệp lên ở đây. Máy chủ kiểm chữ ký rồi mới áp dụng; máy trạm kiểm lại lần nữa trước khi dùng.')));
        const editBtn = admin && d.editor && d.editor.ok && !(d.key && d.key.error) ? h('button', { class: 'btn primary', onclick: () => aiPolicyEditor(view, d, () => route()) }, 'Sửa chính sách') : null;
        // khoá đã nhớ trên trình duyệt này (nếu có)
        const keyNote = h('span', { class: 'muted small' });
        if (admin && canSign()) ORGKEY.get().then(k => { if (k && k.pub === d.pub) put(keyNote, 'Khoá ký đã nhớ trên trình duyệt này (vân tay ', h('code', { raw: true }, k.fp), ') · ',
          h('button', { class: 'link', onclick: async () => { await ORGKEY.del(); toast('Đã quên khoá trên trình duyệt này.'); put(keyNote); } }, 'Quên khoá')); });
        // thêm máy vào nhóm ai-guard (máy trong nhóm mới nhận chính sách)
        const addBox = h('div');
        const addMachines = async () => {
          const all = await api('agents').catch(() => ({ items: [] })), inG = new Set((d.agents || []).map(a => a.id));
          const out = all.items.filter(a => !inG.has(a.id));
          if (!out.length) { put(addBox, h('p', { class: 'muted small' }, 'Mọi máy đã ở trong nhóm.')); return; }
          const cks = out.map(a => h('label', { class: 'ckl' }, h('input', { type: 'checkbox', value: a.id }), ' ', raw(a.name), a.os && a.os.name ? h('span', { class: 'muted small' }, ' · ', raw(a.os.name)) : null));
          put(addBox, h('div', { class: 'xl-box' }, h('div', { class: 'ckgrid' }, cks), h('div', { class: 'actions', style: 'margin:0' },
            h('button', { class: 'btn primary', onclick: async () => { const ids = cks.map(l => l.querySelector('input')).filter(i => i.checked).map(i => i.value);
              if (!ids.length) { toast('Chọn ít nhất một máy.'); return; }
              try { const { text } = await groupMembers(d.group, ids, true); toast(text + ' Máy nhận chính sách trong vài phút (cần đã cài CyberEye-aiguard).'); route(); } catch (e) { toast(e.message); } } }, 'Thêm vào nhóm'),
            h('button', { class: 'btn', onclick: () => put(addBox) }, 'Huỷ'))));
        };
        put(view,
          h('div', { class: 'h2r', style: 'justify-content:space-between;margin-bottom:12px' }, h('p', { class: 'muted', style: 'margin:0' }, 'Chính sách sử dụng AI cho máy trạm trong nhóm ', h('code', { raw: true }, d.group), ': công cụ AI nào được phép, bị cấm, cách xử lý khi AI truy cập tài liệu mật. ',
            'Chính sách được ký bằng khoá của đơn vị; máy chủ chỉ giữ khoá công khai để kiểm tra.'), editBtn),
          keyNote, keyBanner,
          !d.exists ? h('div', { class: 'card' }, h('h2', {}, 'Chưa có chính sách AI'),
            h('p', {}, 'Nhóm ', h('code', { raw: true }, d.group), ' chưa có tệp ', h('code', {}, 'aiguard-policy.yml'), '. Máy trạm cài CyberEye-aiguard sẽ không có chính sách để áp dụng.'),
            d.dirOk ? null : h('p', { class: 'warn-t' }, 'Máy chủ chưa gắn thư mục nhóm (', h('code', {}, 'data/ai-guard-group'), '). Chạy lại ', h('code', {}, 'setup.sh'), ' hoặc ', h('code', {}, 'deploy-update.sh'), '.')) : [
            h('div', { class: 'grid g4' },
              h('div', { class: 'card kpi low' }, h('div', { class: 'l' }, 'Phiên bản'), h('div', { class: 'n', raw: true }, s ? s.version : '?'), h('div', { class: 'h' }, 'cập nhật ' + V.time(d.mtime, 'short'))),
              h('div', { class: 'card kpi ' + ((AI_MODE[s && s.mode] || [])[1] || 'low') }, h('div', { class: 'l' }, 'Chế độ mặc định'), h('div', { class: 'n' }, s ? (AI_MODE[s.mode] || [s.mode])[0] : '?'), h('div', { class: 'h' }, s ? (AI_MODE[s.mode] || [, , ''])[2] : '')),
              h('div', { class: 'card kpi ' + (d.signature === 'hop_le' ? 'low' : 'high') }, h('div', { class: 'l' }, 'Chữ ký'), h('div', { class: 'n' }, sig[0]), h('div', { class: 'h' }, sig[2])),
              h('div', { class: 'card kpi ' + (agents.length && got < agents.length ? 'med' : 'low') }, h('div', { class: 'l' }, 'Máy đã nhận bản này'), h('div', { class: 'n' }, `${V.num(got)}/${V.num(agents.length)}`),
                h('div', { class: 'h' }, d.agents ? 'theo báo cáo của CyberEye-aiguard trong 7 ngày' : 'chưa đọc được danh sách máy'))),
            d.parseError ? h('div', { class: 'banner warn mt', role: 'alert' }, 'Nội dung chính sách đang áp dụng có lỗi: ', raw(d.parseError)) : null,
            s ? h('div', { class: 'grid g2 mt' },
              h('div', { class: 'card' }, h('h2', {}, 'Công cụ AI'),
                h('h3', {}, 'Được phép'), toolChips(s.allowed, 'Không có công cụ nào trong danh sách cho phép.'),
                h('h3', {}, 'Bị cấm'), toolChips(s.denied, 'Không cấm công cụ nào.'),
                h('p', { class: 'muted small' }, `Danh mục nhận diện: ${V.num(s.signatures)} công cụ AI, ${V.num(s.domains)} tên miền dịch vụ AI.`)),
              h('div', { class: 'card' }, h('h2', {}, 'Mạng, dữ liệu mật, quyền riêng tư'),
                h('dl', { class: 'kv' },
                  h('dt', {}, 'Trình duyệt vào trang AI'), h('dd', {}, AI_ACT[s.network.web_ai] || s.network.web_ai),
                  h('dt', {}, 'Chương trình lạ gọi API AI'), h('dd', {}, AI_ACT[s.network.unknown_client] || s.network.unknown_client),
                  h('dt', {}, 'Theo dõi mạng'), h('dd', {}, s.network.enabled ? 'Bật' : 'Tắt'),
                  h('dt', {}, 'Bảo vệ tài liệu mật'), h('dd', {}, s.data.enabled ? `Bật · khi AI đọc tài liệu mật: ${AI_ACT[s.data.on_access] || s.data.on_access}` : 'Tắt'),
                  h('dt', {}, 'Dòng lệnh công cụ AI'), h('dd', {}, AI_PRIV[s.privacy.tool] || s.privacy.tool),
                  h('dt', {}, 'Báo cho người dùng'), h('dd', {}, s.notify ? 'Có' : 'Không')),
                s.data.paths.length ? [h('h3', {}, 'Thư mục mật'), h('ul', { class: 'plain' }, s.data.paths.map(p => h('li', {}, h('code', { raw: true }, p))))] : null)) : null,
            s && s.profiles.length ? h('div', { class: 'card mt' }, h('h2', {}, 'Hồ sơ theo nhóm máy ', h('span', { class: 'muted' }, '· hồ sơ ĐẦU TIÊN khớp tên máy được áp dụng')),
              h('div', { class: 'tablewrap flat' }, h('table', {}, h('thead', {}, h('tr', {}, ['Hồ sơ', 'Tên máy khớp', 'Chế độ', 'Cho phép thêm', 'Cấm thêm'].map(t => h('th', {}, t)))),
                h('tbody', {}, s.profiles.map(p => h('tr', {}, h('td', { raw: true }, p.name), h('td', {}, p.hosts.map(x => h('code', { raw: true, class: 'tg' }, x))),
                  h('td', {}, p.mode ? modeBadge(p.mode) : h('span', { class: 'muted small' }, 'như mặc định')),
                  h('td', { raw: true }, p.allow.join(', ')), h('td', { raw: true }, p.deny.join(', '))))))))
              : null],
          h('div', { class: 'card mt' }, h('h2', {}, h('span', {}, 'Máy trong nhóm ', h('code', { raw: true }, d.group)), admin && d.agents ? h('span', { class: 'h2r' }, h('button', { class: 'btn', onclick: addMachines }, icon('plus'), 'Thêm máy')) : null), addBox,
            !d.agents ? h('p', { class: 'muted' }, d.groupExists === false ? 'Chưa đọc được nhóm này từ Wazuh.' : 'Chưa đọc được danh sách máy.')
              : !agents.length ? h('p', { class: 'empty' }, 'Chưa có máy nào trong nhóm. Bấm "Thêm máy" để chọn máy nhận chính sách.')
              : h('div', { class: 'tablewrap flat' }, h('table', {}, h('thead', {}, h('tr', {}, ['Máy', 'Agent Wazuh', 'Chính sách đang chạy', 'Chữ ký', 'Chế độ / hồ sơ', 'Báo cáo gần nhất'].map(t => h('th', {}, t)))),
                h('tbody', {}, agents.map(a => { const g = a.guard;
                  return h('tr', {}, h('td', {}, raw(a.name), a.os ? h('span', { class: 'muted small' }, ' · ', raw(a.os)) : null), h('td', {}, V.agentStatus(a.status)[0]),
                    h('td', {}, !g ? h('span', { class: 'muted' }, 'chưa thấy CyberEye-aiguard báo về') : [raw(g.version || '?'), ' ', g.hash === d.sha256 ? h('span', { class: 'lv ok' }, 'bản hiện tại') : h('span', { class: 'lv med' }, 'bản khác')]),
                    h('td', {}, !g || g.verified === null ? '—' : g.verified ? 'hợp lệ' : h('span', { class: 'warn-t' }, 'không kiểm được')),
                    h('td', {}, g ? [g.mode ? modeBadge(g.mode) : '—', g.profile ? h('span', { class: 'muted small' }, ' · ', raw(g.profile)) : null] : '—'),
                    h('td', { class: 'time' }, g && g.ts ? V.ago(g.ts) : '—')); }))))),
          h('details', { class: 'card mt' }, h('summary', {}, 'Nâng cao: áp dụng tệp đã ký bằng lệnh'),
            admin ? [h('p', { class: 'muted small' }, 'Chọn tệp chính sách và tệp chữ ký đi kèm. Máy chủ kiểm chữ ký, kiểm nội dung, lưu bản cũ vào lịch sử rồi mới áp dụng; các máy trong nhóm nhận trong vài phút.'),
              h('div', { class: 'filters' }, h('label', { class: 'small' }, 'Chính sách (', h('code', {}, '.yml'), ') ', fPol), h('label', { class: 'small' }, 'Chữ ký (', h('code', {}, '.sig'), ') ', fSig),
                h('button', { class: 'btn primary', onclick: upload, disabled: !!(d.key && d.key.error) }, 'Kiểm chữ ký và áp dụng')), msg, confirmBox]
              : h('p', { class: 'muted' }, 'Chỉ quản trị viên áp dụng được chính sách mới.'),
            steps),
          hist.items.length ? h('div', { class: 'card mt' }, h('h2', {}, 'Lịch sử áp dụng'), h('ul', { class: 'list' }, hist.items.map(x => h('li', {},
            h('span', { class: 't' }, V.time(x.ts, 'short'), ' · ', raw(x.user), ' · phiên bản ', raw(x.version || '?')),
            admin && x.b64 && x.sig ? h('button', { class: 'link', onclick: () => send(x.b64, x.sig, false) }, 'Áp lại bản này') : null)))) : null,
          d.exists ? h('details', { class: 'mt' }, h('summary', {}, 'Nội dung đầy đủ (', V.num(d.bytes), ' byte · mã băm ', h('code', { raw: true }, (d.sha256 || '').slice(0, 16)), '…)'), h('pre', { raw: true }, d.text)) : null);
      }
    
      // ---------- Cài đặt chung: quản trị viên đặt, áp cho MỌI người dùng ----------
      const SET_FIELDS = [
        ['Kết nối máy trạm', [['manager_addr', 'Địa chỉ máy chủ cho agent mới', 'text', 'Máy trạm dùng địa chỉ này để gửi dữ liệu về (cổng 1514, 1515). Để trống: dùng biến môi trường, nếu không có thì dùng tên miền đang truy cập.']]],
        ['Hiển thị mặc định', [
          ['default_hours', 'Khoảng thời gian mặc định', 'ranges', 'Áp cho người chưa tự chọn khoảng thời gian trên trình duyệt của mình.'],
          ['alert_min', 'Hàng đợi Cảnh báo hiện từ mức', [[0, 'Mọi mức độ'], [7, 'Trung bình (7+)'], [10, 'Mức 10 trở lên'], [12, 'Cao (12+)'], [15, 'Chỉ Nghiêm trọng (15)']], 'Cảnh báo dưới mức này vẫn được lưu và tìm được, chỉ không hiện mặc định.'],
          ['urgent_min', '"Cần xử lý trước" ở Tổng quan từ mức', [[7, 'Trung bình (7+)'], [10, 'Mức 10 trở lên'], [12, 'Cao (12+)'], [15, 'Chỉ Nghiêm trọng (15)']], 'Mức 10 gồm cả dò mật khẩu.'],
          ['refresh_sec', 'Tự làm mới các trang theo dõi', [[0, 'Tắt'], [15, 'Mỗi 15 giây'], [30, 'Mỗi 30 giây'], [60, 'Mỗi phút'], [120, 'Mỗi 2 phút'], [300, 'Mỗi 5 phút']], 'Tổng quan, Kiểm soát AI, Máy giám sát, Tình trạng hệ thống. Làm mới dày hơn thì kho dữ liệu chịu tải nhiều hơn.']]],
        ['Thông báo chung', [['notice', 'Nội dung thông báo', 'textarea', 'Hiện ở đầu mọi trang cho mọi người dùng, ví dụ lịch bảo trì. Để trống để tắt. Tối đa 300 ký tự.'],
          ['notice_kind', 'Kiểu thông báo', [['info', 'Thông tin'], ['warn', 'Cần chú ý']], '']]]];
      async function settingsPage(view) {
        const [d, hist] = await Promise.all([api('settings'), api('config/history?kind=settings&name=chung').catch(() => ({ items: [] }))]);
        const admin = d.admin, inputs = {};
        const msg = h('div', { role: 'status' });
        const field = ([k, label, kind, help]) => {
          const v = d.values[k], id = 'set-' + k;
          let el;
          if (kind === 'text') el = h('input', { id, type: 'text', value: v, placeholder: 'ví dụ: 192.168.1.10 hoặc soc.congty.vn', maxlength: 253, spellcheck: 'false' });
          else if (kind === 'textarea') el = h('textarea', { id, maxlength: 300, rows: 2 }, v);
          else el = h('select', { id }, (kind === 'ranges' ? Object.entries(state.me.ranges).map(([x, t]) => [+x, t]) : kind).map(([x, t]) => h('option', { value: String(x), selected: x === v }, t)));
          if (!admin) el.disabled = true;
          inputs[k] = el;
          const dv = d.defaults[k], isDef = v === dv;
          return h('div', { class: 'set-row' }, h('label', { for: id }, label), h('div', {}, el,
            h('p', { class: 'muted small' }, help, k === 'manager_addr' && d.env_manager ? [' Biến môi trường hiện có: ', h('code', { raw: true }, d.env_manager), '.'] : null,
              !isDef && kind !== 'textarea' && kind !== 'text' ? h('span', { class: 'chg' }, ' · đã đổi so với mặc định') : null)));
        };
        const value = (k) => { const el = inputs[k], dv = d.defaults[k]; return typeof dv === 'number' ? +el.value : el.value.trim(); };
        const save = h('button', { class: 'btn primary', onclick: async () => {
          const changed = Object.fromEntries(Object.keys(inputs).filter(k => value(k) !== d.values[k]).map(k => [k, value(k)]));
          if (!Object.keys(changed).length) { put(msg, h('p', { class: 'muted' }, 'Không có gì thay đổi.')); return; }
          save.disabled = true; put(msg, h('p', { class: 'muted' }, 'Đang lưu…'));
          try {
            await api('settings', { method: 'POST', body: JSON.stringify({ seq: d.seq, values: changed }) });
            state.me = await api('me');   // áp ngay cho phiên này; người khác nhận khi mở lại trang
            if (!localStorage.getItem('soc_h')) state.h = +state.me.settings.default_hours || 24;
            ranges(); notice(); toast('Đã lưu cài đặt chung'); await route();
          } catch (e) { put(msg, h('div', { class: 'banner warn', role: 'alert' }, e.message)); save.disabled = false; }
        } }, 'Lưu cài đặt');
        put(view,
          h('p', { class: 'muted' }, 'Cài đặt áp cho mọi người dùng VNCyberEye. ', admin ? 'Mỗi lần lưu đều có lịch sử và được ghi vào Nhật ký hoạt động.' : 'Chỉ quản trị viên đổi được.'),
          !d.readable ? h('div', { class: 'banner warn', role: 'alert' }, 'Chưa đọc được cài đặt đã lưu; đang hiện giá trị mặc định.') : null,
          SET_FIELDS.map(([g, fs]) => h('div', { class: 'card mt set' }, h('h2', {}, g), fs.map(field))),
          admin ? h('div', { class: 'actions mt' }, save, h('span', { class: 'muted small' }, d.at ? ['Lần sửa gần nhất: ', V.time(d.at, 'short'), ' · ', raw(d.by || '')] : 'Đang dùng giá trị mặc định.')) : null, msg,
          h('div', { class: 'card mt' }, h('h2', {}, 'Ngoài trang này'), h('ul', { class: 'plain' },
            h('li', {}, 'Ngưỡng phát hiện (số lần đăng nhập sai, khoảng thời gian…) nằm trong quy tắc Wazuh: xem ở ', h('a', { href: '#/quy-tac' }, 'Quy tắc phát hiện'), '. Quy tắc của VNCyberEye quản lý trong mã nguồn; quy tắc riêng của đơn vị sửa trong ', h('code', {}, 'local_rules.xml'), '.'),
            h('li', {}, 'Máy trạm thu thập gì: ', h('a', { href: '#/giam-sat' }, 'Cấu hình giám sát'), '. Chính sách dùng AI: ', h('a', { href: '#/chinh-sach-ai' }, 'Chính sách AI'), '.'),
            h('li', {}, 'Tài khoản và phân quyền: Wazuh nâng cao › Bảo mật (mọi thay đổi đều vào Nhật ký hoạt động).'))),
          hist.items.length ? h('div', { class: 'card mt' }, h('h2', {}, 'Lịch sử thay đổi'), h('ul', { class: 'list' }, hist.items.map(x => {
            let b = {}, a = {}; try { b = JSON.parse(x.before || '{}'); a = JSON.parse(x.after || '{}'); } catch (e) { /* bỏ qua */ }
            const ch = Object.keys(a).filter(k => a[k] !== b[k]);
            const name = (k) => { for (const [, fs] of SET_FIELDS) for (const f of fs) if (f[0] === k) return f[1]; return k; };
            return h('li', {}, h('span', { class: 't' }, V.time(x.ts, 'short'), ' · ', raw(x.user), ' · ', ch.map(name).join(', ') || 'không đổi'));
          }))) : null);
      }
    
      // ---------- Nhật ký hoạt động: ai làm gì, lúc nào, từ đâu, kết quả (CHỈ quản trị viên) ----------
      // Máy chủ ghi MỌI yêu cầu tới dashboard (cả trang Wazuh gốc); người dùng không sửa / xoá được từ giao diện.
      const AU_KIND = [['xem', 'Xem'], ['dang_nhap', 'Đăng nhập / đăng xuất'], ['thay_doi', 'Thay đổi'], ['bao_mat', 'Thay đổi nhạy cảm']];
      const AU_RES = { thanh_cong: ['Thành công', 'ok'], bi_tu_choi: ['Bị từ chối quyền', 'high'], chua_dang_nhap: ['Chưa đăng nhập / sai mật khẩu', 'med'], loi: ['Lỗi', 'med'] };
      // thứ tự xếp chồng (dưới → trên) + chỉ số trong mảng số liệu của máy chủ (xem, thay_doi, bao_mat, dang_nhap); màu đã kiểm tra validate_palette sáng + tối
      const AU_SERIES = [{ name: 'Xem', cls: 'c2', i: 0 }, { name: 'Đăng nhập / đăng xuất', cls: 'c1', i: 3 }, { name: 'Thay đổi', cls: 'c3', i: 1 }, { name: 'Thay đổi nhạy cảm', cls: 'c4', i: 2 }];
      const csvCell = (v) => { let s = String(v === undefined || v === null ? '' : v); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return '"' + s.replace(/"/g, '""') + '"'; };   // chặn công thức khi mở bằng Excel
      async function auditPage(view) {
        if (!state.me.admin) { put(view, h('div', { class: 'banner warn', role: 'alert' }, 'Chỉ quản trị viên được xem nhật ký hoạt động. Tài khoản của bạn ở chế độ chỉ xem.')); return; }
        if (location.hash === '#/cua-toi') { state.audit = { user: state.me.user }; history.replaceState(null, '', location.pathname); }
        const f = state.audit || (state.audit = {});
        const search = h('input', { type: 'search', placeholder: 'Tìm thao tác, đối tượng, đường dẫn…', value: f.q || '', 'aria-label': 'Tìm trong nhật ký' });
        const user = h('input', { type: 'text', placeholder: 'Tài khoản', value: f.user || '', 'aria-label': 'Lọc theo tài khoản', size: 14 });
        const kind = h('select', { 'aria-label': 'Loại thao tác' }, h('option', { value: '' }, 'Mọi loại thao tác'), AU_KIND.map(([k, t]) => h('option', { value: k, selected: f.kind === k }, t)));
        const res = h('select', { 'aria-label': 'Kết quả' }, h('option', { value: '' }, 'Mọi kết quả'), Object.entries(AU_RES).map(([k, [t]]) => h('option', { value: k, selected: f.result === k }, t)));
        const only = h('input', { type: 'checkbox', checked: f.only === 'canh-bao', id: 'au-only' });
        const apply = () => { Object.assign(f, { q: search.value.trim(), user: user.value.trim(), kind: kind.value, result: res.value, only: only.checked ? 'canh-bao' : '' }); load(); };
        for (const el of [search, user]) el.addEventListener('keydown', (e) => { if (e.key === 'Enter') apply(); });
        for (const el of [kind, res, only]) el.addEventListener('change', apply);
        const top = h('div'), tbody = h('tbody'), more = h('div', { class: 'au-pager' });
        let rows = [];
        const pick = (k, v) => { f[k] = v; if (k === 'user') user.value = v; load(); };
        const resBadge = (r) => { const [t, c] = AU_RES[r] || ['Không rõ', 'low']; return h('span', { class: 'lv ' + c }, t); };
        const exportCsv = () => {
          const head = ['Thời gian', 'Tài khoản', 'Quản trị viên', 'Địa chỉ IP', 'Loại', 'Thao tác', 'Đối tượng', 'Chi tiết', 'Phương thức', 'Đường dẫn', 'Mã trả về', 'Kết quả', 'Số lần'];
          const lines = [head.map(csvCell).join(',')].concat(rows.map(x => [x.ts || x.timestamp, x.user, x.admin ? 'có' : 'không', x.ip, (AU_KIND.find(k => k[0] === x.kind) || [, x.kind])[1], x.action, x.target, x.detail,
            x.method, x.path, x.status, (AU_RES[x.result] || [x.result])[0], x.count].map(csvCell).join(',')));
          const a = h('a', { href: URL.createObjectURL(new Blob(['\ufeff' + lines.join('\r\n')], { type: 'text/csv;charset=utf-8' })), download: `nhat-ky-hoat-dong-${new Date().toISOString().slice(0, 10)}.csv` });
          document.body.append(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
        };
        async function load(after) {
          const p = new URLSearchParams({ h: state.h }); for (const k of ['q', 'user', 'ip', 'kind', 'result', 'only']) if (f[k]) p.set(k, f[k]);
          if (after) p.set('after', after);
          const d = await api('audit?' + p);
          if (!after) {
            rows = []; tbody.replaceChildren();
            const st = d.stats, rangeTxt = state.me.ranges[state.h];
            const changes = (st.kind.thay_doi || 0) + (st.kind.bao_mat || 0), denied = st.res.bi_tu_choi || 0;
            const kpi = (cls, l, n, hint, click) => h(click ? 'button' : 'div', { class: 'card kpi ' + cls, onclick: click }, h('div', { class: 'l' }, l), h('div', { class: 'n' }, V.num(n)), h('div', { class: 'h' }, hint));
            put(top,
              h('div', { class: 'grid g4' },
                kpi('low', 'Thao tác ghi nhận', d.total, 'trong ' + rangeTxt + ' qua (khớp bộ lọc)'),
                kpi(changes ? 'med' : 'low', 'Thay đổi', changes, `${V.num(st.kind.bao_mat || 0)} thay đổi nhạy cảm · bấm để lọc`, () => { kind.value = 'bao_mat'; apply(); }),
                kpi(st.loginFail ? 'high' : 'low', 'Đăng nhập thất bại', st.loginFail, 'sai mật khẩu / phiên hết hạn · bấm để lọc', () => { kind.value = 'dang_nhap'; res.value = 'chua_dang_nhap'; apply(); }),
                kpi(denied ? 'high' : 'low', 'Bị từ chối quyền', denied, 'cố làm việc không được phép · bấm để lọc', () => { kind.value = ''; res.value = 'bi_tu_choi'; apply(); })),
              h('div', { class: 'mt' }, chartCard('Hoạt động theo thời gian', st.time, AU_SERIES, { h: 190, w: 1180 })),
              h('div', { class: 'grid g3 mt' },
                rankCard('Tài khoản hoạt động nhiều nhất', 'Tài khoản', st.users.map(([u, n, bad]) => [h('span', {}, raw(u), bad ? h('span', { class: 'muted small' }, ` · ${V.num(bad)} lần lỗi / từ chối`) : null), n, null, () => pick('user', u)])),
                rankCard('Địa chỉ IP truy cập', 'Địa chỉ IP', st.ips.map(([ip, n]) => [raw(ip || '(không rõ)'), n, null, ip ? () => pick('ip', ip) : null])),
                rankCard('Thao tác nhiều nhất', '', st.actions.map(([a, n]) => [raw(a), n, null, null]))),
              f.ip || f.user ? h('div', { class: 'chips mt' }, f.user ? h('button', { class: 'chip', onclick: () => pick('user', '') }, 'Tài khoản: ', raw(f.user), ' ×') : null,
                f.ip ? h('button', { class: 'chip', onclick: () => pick('ip', '') }, 'IP: ', raw(f.ip), ' ×') : null) : null);
            if (!d.items.length) tbody.append(h('tr', {}, h('td', { colspan: 6, class: 'empty' }, 'Chưa có hoạt động nào khớp bộ lọc. Nhật ký mới có thể mất khoảng 1 phút để hiện ra.')));
          }
          for (const x of d.items) {
            rows.push(x);
            tbody.append(h('tr', { class: 'au-row' },
              h('td', { class: 'time', title: x.ts_last ? 'Lần cuối: ' + V.time(x.ts_last) : null }, V.time(x.ts || x.timestamp)),
              h('td', { class: 'nowrap' }, raw(x.user), x.admin ? h('span', { class: 'muted small' }, ' · quản trị') : null),
              h('td', { class: 'nowrap' }, raw(x.ip)),
              h('td', { class: 'act' }, h('b', { raw: true }, x.action), x.target ? h('code', { class: 'tg', raw: true }, x.target) : null, x.detail ? h('span', { class: 'muted small tg', raw: true }, x.detail) : null),
              h('td', { class: 'au-res' }, resBadge(x.result), x.status ? h('span', { class: 'muted small' }, ' ' + x.status) : null),
              h('td', { class: 'num' }, V.num(x.count || 1))));
          }
          put(more, d.next ? h('button', { class: 'btn', onclick: () => load(d.next) }, 'Xem thêm 100 dòng') : null,
            rows.length ? h('button', { class: 'btn', onclick: exportCsv }, 'Tải về CSV (' + V.num(rows.length) + ' dòng đã hiện)') : null);
        }
        put(view, h('p', { class: 'muted' }, 'Mọi thao tác của người dùng trên hệ thống, cả trang VNCyberEye lẫn Wazuh nâng cao: ai, lúc nào, từ địa chỉ nào, làm gì, kết quả ra sao. ',
          'Máy chủ tự ghi, người dùng không sửa hoặc xoá được từ giao diện. Lượt xem lặp lại trong 1 phút được gộp thành một dòng (cột "Số lần"). Không ghi mật khẩu và nội dung tệp.'),
          h('div', { class: 'filters' }, search, user, kind, res, h('label', { class: 'small', for: 'au-only' }, only, ' Chỉ thao tác cần chú ý'),
            h('button', { class: 'btn primary', onclick: apply }, 'Lọc'),
            h('button', { class: 'btn', onclick: () => { state.audit = {}; route(); } }, 'Xoá bộ lọc')),
          top,
          h('div', { class: 'tablewrap mt' }, h('table', {}, h('thead', {}, h('tr', {}, ['Thời gian', 'Tài khoản', 'Địa chỉ IP', 'Thao tác', 'Kết quả'].map(t => h('th', {}, t)), h('th', { class: 'num' }, 'Số lần'))), tbody)),
          more,
          h('p', { class: 'muted small' }, 'Thao tác nhạy cảm (sửa quy tắc, cấu hình giám sát, tài khoản / phân quyền), đăng nhập sai nhiều lần và dò quyền còn sinh cảnh báo trong trang Cảnh báo (nhóm ',
            h('code', { raw: true }, 'vncybereye_audit'), ', mức 7 trở lên).'));
        await load();
      }
    
      // ---------- Cấu hình giám sát (agent.conf theo nhóm máy) ----------
      // Đọc XML bằng DOMParser chỉ để TÓM TẮT (textContent), không chèn HTML
      function confSummary(xml) {
        const doc = new DOMParser().parseFromString('<r>' + String(xml || '').replace(/<\?xml[^>]*\?>/, '') + '</r>', 'application/xml');
        if (doc.querySelector('parsererror')) return null;
        const txt = (e, sel) => { const x = e.querySelector(sel); return x ? x.textContent.trim() : ''; };
        return {
          logs: [...doc.querySelectorAll('localfile')].map(e => [txt(e, 'location') || txt(e, 'command'), txt(e, 'log_format')]),
          dirs: [...doc.querySelectorAll('syscheck > directories')].map(e => [e.textContent.trim(), ['realtime', 'whodata', 'report_changes'].filter(a => e.getAttribute(a) === 'yes')]),
          freq: [...doc.querySelectorAll('syscheck > frequency')].map(e => e.textContent.trim())[0] || '',
          off: [...doc.querySelectorAll('syscheck > disabled, rootcheck > disabled, sca > enabled')].map(e => [e.parentNode.nodeName, e.nodeName, e.textContent.trim()]),
        };
      }
      const ATTR = { realtime: 'theo dõi tức thời', whodata: 'ghi người thay đổi', report_changes: 'lưu nội dung thay đổi' };
      // đọc agent.conf thành biểu mẫu; ghi lại phần biểu mẫu CHƯA thể hiện được (lưu bằng biểu mẫu sẽ bỏ phần đó → báo trước)
      function formFrom(xml, opt) {
        const form = { freq_h: 0, dirs: [], logs: [], channels: [] }, lossy = new Set();
        const doc = new DOMParser().parseFromString('<r>' + String(xml || '').replace(/<\?xml[^>]*\?>/, '') + '</r>', 'application/xml');
        if (doc.querySelector('parsererror')) return { form, lossy: ['nội dung XML hiện tại bị lỗi'] };
        for (const ac of doc.documentElement.children) {
          if (ac.nodeName !== 'agent_config') { lossy.add('<' + ac.nodeName + '>'); continue; }
          for (const at of ac.attributes) if (!(at.name === 'os' && at.value === 'Windows')) lossy.add(`<agent_config ${at.name}="${at.value}">`);
          for (const el of ac.children) {
            if (el.nodeName === 'syscheck') for (const s of el.children) {
              if (s.nodeName === 'frequency') { const h1 = +s.textContent / 3600; if (opt.freq_h.includes(h1)) form.freq_h = h1; else lossy.add('<frequency>' + s.textContent.trim()); }
              else if (s.nodeName === 'directories') {
                for (const at of s.attributes) if (!['check_all', 'realtime', 'whodata', 'report_changes'].includes(at.name)) lossy.add(`<directories ${at.name}>`);
                for (const path of s.textContent.split(',').map(x => x.trim()).filter(Boolean))
                  form.dirs.push({ path, realtime: s.getAttribute('realtime') === 'yes', whodata: s.getAttribute('whodata') === 'yes', changes: s.getAttribute('report_changes') === 'yes' });
              } else lossy.add('<syscheck><' + s.nodeName + '>');
            } else if (el.nodeName === 'localfile') {
              const fmt = (el.querySelector('log_format') || {}).textContent, loc = ((el.querySelector('location') || {}).textContent || '').trim();
              const extra = [...el.children].filter(c => !['log_format', 'location'].includes(c.nodeName)).map(c => c.nodeName);
              if (fmt === 'eventchannel' && opt.channels[loc] && !extra.length) form.channels.push(loc);
              else if (opt.formats[fmt] && loc && !extra.length) form.logs.push({ path: loc, format: fmt });
              else lossy.add('<localfile> ' + (fmt || '') + ' ' + (loc || [...el.children].map(c => c.nodeName).join(',')));
            } else lossy.add('<' + el.nodeName + '>');
          }
        }
        return { form, lossy: [...lossy] };
      }
      const DIR_HINT = [['/etc', 'Cấu hình hệ thống Linux'], ['/var/www', 'Mã nguồn web'], ['/root/.ssh', 'Khoá SSH của root'], ['C:\\inetpub\\wwwroot', 'Web IIS'], ['C:\\Windows\\System32\\drivers\\etc', 'Tệp hosts Windows']];
      const LOG_HINT = [['/var/log/nginx/access.log', 'apache'], ['/var/log/nginx/error.log', 'syslog'], ['/var/log/auth.log', 'syslog'], ['/var/log/audit/audit.log', 'audit'],
        ['C:\\inetpub\\logs\\LogFiles\\W3SVC1\\u_ex*.log', 'iis']];
      function groupForm(el, g, d, onDone) {
        const opt = d.options, { form, lossy } = formFrom(d.content, opt);
        const msg = h('div', { role: 'status' });
        const dirBox = h('div', { class: 'frows' }), logBox = h('div', { class: 'frows' });
        const rm = (arr, x, redraw) => h('button', { class: 'ibtn', title: 'Bỏ dòng này', 'aria-label': 'Bỏ dòng này', onclick: () => { arr.splice(arr.indexOf(x), 1); redraw(); } }, '×');
        const drawDirs = () => put(dirBox, form.dirs.length ? form.dirs.map(x => h('div', { class: 'frow' },
          h('input', { value: x.path, 'aria-label': 'Thư mục', placeholder: '/var/www hoặc C:\\inetpub', spellcheck: 'false', oninput: (e) => { x.path = e.target.value; } }),
          [['realtime', 'Tức thời'], ['whodata', 'Ghi ai sửa'], ['changes', 'Lưu nội dung đổi']].map(([k, t]) => h('label', { class: 'ckl' }, h('input', { type: 'checkbox', checked: x[k], onchange: (e) => { x[k] = e.target.checked; } }), ' ' + t)),
          rm(form.dirs, x, drawDirs))) : h('p', { class: 'muted small' }, 'Chưa theo dõi thêm thư mục nào.'));
        const drawLogs = () => put(logBox, form.logs.length ? form.logs.map(x => h('div', { class: 'frow' },
          h('input', { value: x.path, 'aria-label': 'Tệp nhật ký', placeholder: '/var/log/app.log', spellcheck: 'false', oninput: (e) => { x.path = e.target.value; } }),
          h('select', { 'aria-label': 'Định dạng', onchange: (e) => { x.format = e.target.value; } }, Object.entries(opt.formats).map(([k, t]) => h('option', { value: k, selected: k === x.format }, t))),
          rm(form.logs, x, drawLogs))) : h('p', { class: 'muted small' }, 'Chưa đọc thêm tệp nhật ký nào.'));
        const hint = (list, add) => h('div', { class: 'chips', style: 'margin:8px 0 0' }, h('span', { class: 'muted small' }, 'Thêm nhanh:'), list.map(([v, t]) => h('button', { class: 'chip', title: t, onclick: () => add(v) }, h('span', { raw: true }, v))));
        const freq = h('select', { 'aria-label': 'Chu kỳ quét toàn vẹn tệp' }, opt.freq_h.map(x => h('option', { value: x, selected: x === form.freq_h }, x ? `Quét toàn bộ mỗi ${x} giờ` : 'Giữ chu kỳ mặc định')));
        const save = h('button', { class: 'btn primary', onclick: async () => {
          save.disabled = true; put(msg, h('p', { class: 'muted' }, 'Đang gửi tới Wazuh để kiểm tra…'));
          const body = { freq_h: +freq.value, dirs: form.dirs.filter(x => x.path.trim()), logs: form.logs.filter(x => x.path.trim()), channels: form.channels };
          try { await api('group', { method: 'POST', body: JSON.stringify({ name: g, form: body }) }); toast('Đã lưu. Các máy trong nhóm tự nhận cấu hình mới trong vài phút.'); onDone(); }
          catch (e) { put(msg, h('div', { class: 'banner warn', role: 'alert' }, e.message)); save.disabled = false; }
        } }, 'Lưu và gửi xuống máy');
        drawDirs(); drawLogs();
        put(el, h('div', { class: 'card gform' }, h('h2', {}, h('span', {}, 'Sửa cấu hình nhóm ', h('code', {}, raw(g)))),
          lossy.length ? h('div', { class: 'banner warn', role: 'alert' }, h('span', {}, 'Cấu hình hiện tại có phần biểu mẫu chưa hiển thị được: ',
            lossy.slice(0, 6).map((x, i) => [i ? ', ' : '', h('code', {}, raw(x))]), lossy.length > 6 ? '…' : '',
            '. Lưu bằng biểu mẫu sẽ BỎ các phần này (bản cũ vẫn ở lịch sử). Muốn giữ: dùng "Sửa XML (nâng cao)".')) : null,
          h('h3', {}, 'Theo dõi thay đổi tệp'), h('p', { class: 'muted small' }, 'Báo khi tệp trong thư mục bị thêm, sửa, xoá. "Tức thời": báo ngay thay vì chờ lượt quét. "Ghi ai sửa": kèm tài khoản và tiến trình đã sửa (Linux cần auditd).'),
          dirBox, h('div', { class: 'actions' }, h('button', { class: 'btn', onclick: () => { form.dirs.push({ path: '', realtime: true, whodata: false, changes: false }); drawDirs(); dirBox.querySelector('.frow:last-child input').focus(); } }, icon('plus'), 'Thêm thư mục'), freq),
          hint(DIR_HINT, (v) => { if (!form.dirs.some(x => x.path === v)) form.dirs.push({ path: v, realtime: true, whodata: false, changes: false }); drawDirs(); }),
          h('h3', { class: 'mt' }, 'Đọc tệp nhật ký'), h('p', { class: 'muted small' }, 'Tệp log của ứng dụng trên máy. Được dùng dấu * cho tệp xoay vòng theo ngày.'),
          logBox, h('div', { class: 'actions' }, h('button', { class: 'btn', onclick: () => { form.logs.push({ path: '', format: 'syslog' }); drawLogs(); logBox.querySelector('.frow:last-child input').focus(); } }, icon('plus'), 'Thêm tệp nhật ký')),
          hint(LOG_HINT.map(([v, f0]) => [v, opt.formats[f0]]), (v) => { const f0 = LOG_HINT.find(x => x[0] === v)[1]; if (!form.logs.some(x => x.path === v)) form.logs.push({ path: v, format: f0 }); drawLogs(); }),
          h('h3', { class: 'mt' }, 'Nhật ký sự kiện Windows (thu thêm)'), h('p', { class: 'muted small' }, 'Security, System, Application đã được thu sẵn. Chỉ áp cho máy Windows trong nhóm.'),
          h('div', { class: 'ckgrid' }, Object.entries(opt.channels).map(([k, t]) => h('label', { class: 'ckl' }, h('input', { type: 'checkbox', checked: form.channels.includes(k),
            onchange: (e) => { if (e.target.checked) form.channels.push(k); else form.channels.splice(form.channels.indexOf(k), 1); } }), ' ' + t))),
          h('div', { class: 'actions mt' }, save, h('button', { class: 'btn', onclick: onDone }, 'Huỷ')),
          h('p', { class: 'muted small' }, 'Máy chủ tự tạo cấu hình từ biểu mẫu, Wazuh kiểm tra trước khi nhận; bản cũ được lưu vào lịch sử.'), msg));
        const first = el.querySelector('input,select'); if (first) first.focus();
      }
      async function monitorPage(view) {
        const d = await api('groups');
        let cur = state.group || (d.items.find(g => g.name !== 'default') || d.items[0] || {}).name;
        const detail = h('div');
        // Wazuh chỉ nhận tên nhóm không dấu: "Máy chủ Web" → "may-chu-web" (hiện trước cho người dùng thấy)
        const slug = (v) => v.normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/[đĐ]/g, 'd').toLowerCase().trim().replace(/[^a-z0-9_.-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 64);
        const gmsg = h('p', { class: 'muted small' });
        const name = h('input', { placeholder: 'Tên nhóm mới, ví dụ: Máy chủ Web', 'aria-label': 'Tên nhóm mới', maxlength: 64,
          oninput: () => { const v = slug(name.value); gmsg.className = 'muted small'; gmsg.textContent = v ? 'Sẽ tạo nhóm: ' + v : ''; } });
        put(view,
          h('p', { class: 'muted', style: 'margin-top:0' }, 'Cấu hình giám sát gửi xuống máy theo nhóm: đọc log nào, theo dõi thư mục nào, quét gì. Mọi máy nhận cấu hình nhóm ', h('code', {}, raw('default')), ', cộng thêm các nhóm riêng mà máy thuộc về.'),
          h('div', { class: 'grid g13' },
            card('Nhóm máy', h('ul', { class: 'list' }, d.items.map(g => h('li', {}, h('button', { class: 'row' + (g.name === cur ? ' on' : ''), onclick: () => { cur = g.name; state.group = g.name; route(); } },
              h('span', { class: 't' }, raw(g.name)), h('span', { class: 'count' }, V.num(g.count || 0) + ' máy'))))),
              d.admin ? h('div', { class: 'mt' }, h('div', { class: 'closef' }, name, h('button', { class: 'btn', onclick: async () => {
                const v = slug(name.value);
                if (!v) { gmsg.className = 'err small'; gmsg.textContent = 'Nhập tên nhóm.'; return; }
                try { await api('group', { method: 'POST', body: JSON.stringify({ name: v, create: true }) }); toast('Đã tạo nhóm ' + v); state.group = v; route(); }
                catch (e) { gmsg.className = 'err small'; gmsg.textContent = e.message; }
              } }, icon('plus'), 'Tạo nhóm')), gmsg) : null),
            detail));
        if (cur) await groupDetail(detail, cur, d.admin);
      }
      async function groupDetail(el, g, admin) {
        const d = await api('group?name=' + encodeURIComponent(g));
        const sm = confSummary(d.content);
        const inGroup = new Set(d.agents.map(a => a.id));
        const out = d.all.filter(a => !inGroup.has(a.id));
        const picks = out.map(a => h('label', { class: 'ckl' }, h('input', { type: 'checkbox', value: a.id }), ' ', a.id + ' · ', raw(a.name)));
        const addBtn = h('button', { class: 'btn', onclick: async () => {
          const ids = picks.map(l => l.querySelector('input')).filter(i => i.checked).map(i => i.value);
          if (!ids.length) { toast('Chọn ít nhất một máy.'); return; }
          addBtn.disabled = true;
          try { const { text } = await groupMembers(g, ids, true); toast(text); route(); } catch (e) { toast(e.message); addBtn.disabled = false; }
        } }, icon('plus'), 'Thêm các máy đã chọn');
        const member = async (id, on) => {
          try { await api('group', { method: 'POST', body: JSON.stringify({ name: g, agent: id, member: on }) }); toast(on ? 'Đã thêm máy vào nhóm' : 'Đã gỡ máy khỏi nhóm'); route(); }
          catch (e) { toast(e.message); }
        };
        // xoá nhóm: xác nhận ngay trên trang (không dùng hộp thoại trình duyệt), nói rõ ảnh hưởng tới máy trong nhóm
        const delBox = h('div', { class: 'xl-box', hidden: true, role: 'alert' });
        const askDelete = () => {
          const msg = h('p', { class: 'err small' });
          const yes = h('button', { class: 'btn danger', onclick: async () => {
            yes.disabled = true;
            try { await api('group', { method: 'POST', body: JSON.stringify({ name: g, remove: true }) }); toast('Đã xoá nhóm ' + g); state.group = ''; route(); }
            catch (e) { msg.textContent = e.message; yes.disabled = false; }
          } }, 'Xoá nhóm');
          put(delBox, h('b', {}, 'Xoá nhóm ', h('code', {}, raw(g)), '?'),
            h('p', { style: 'margin:0' }, d.agents.length ? `${d.agents.length} máy trong nhóm sẽ thôi nhận cấu hình của nhóm này (máy vẫn được giám sát theo nhóm default). ` : 'Nhóm chưa có máy nào. ',
              'Nội dung cấu hình được lưu vào lịch sử để tạo lại khi cần.'),
            h('div', { class: 'actions', style: 'margin:0' }, yes, h('button', { class: 'btn', onclick: () => { delBox.hidden = true; } }, 'Huỷ')), msg);
          delBox.hidden = false; yes.focus();
        };
        put(el, h('div', { class: 'card' }, h('h2', {}, h('span', {}, 'Nhóm ', h('code', {}, raw(g))),
            h('span', { class: 'h2r' }, d.editable ? h('button', { class: 'btn primary', onclick: () => groupForm(el, g, d, () => route()) }, 'Sửa cấu hình') : null,
              h('button', { class: 'btn', onclick: () => xmlEditor('group', g, () => route()) }, d.editable ? 'Sửa XML (nâng cao)' : 'Xem cấu hình (XML)'),
              admin && g !== 'default' ? h('button', { class: 'btn danger', onclick: askDelete }, 'Xoá nhóm') : null)),
          delBox,
          d.code ? h('div', { class: 'banner warn' }, h('span', {}, 'Cấu hình chung của mọi máy, quản lý trong mã nguồn VNCyberEye (', h('code', {}, d.code), '). Muốn thêm giám sát cho một số máy: tạo nhóm mới rồi thêm máy vào.')) : null,
          !sm ? h('p', { class: 'err' }, 'Không đọc được nội dung cấu hình (XML lỗi).') : [
            h('h3', {}, 'Nhật ký đang thu thập'), sm.logs.length ? h('div', { class: 'tablewrap flat' }, h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, 'Tệp / lệnh'), h('th', {}, 'Định dạng'))),
              h('tbody', {}, sm.logs.map(([l, f]) => h('tr', {}, h('td', {}, h('code', {}, raw(l))), h('td', {}, raw(f))))))) : h('p', { class: 'muted' }, 'Không khai báo thêm nhật ký nào.'),
            h('h3', { class: 'mt' }, 'Thư mục theo dõi toàn vẹn tệp'), sm.dirs.length ? h('ul', { class: 'list' }, sm.dirs.map(([p, a]) => h('li', {}, h('code', {}, raw(p)), h('span', { class: 'muted small' }, a.map(x => ATTR[x]).join(', '))))) : h('p', { class: 'muted' }, 'Không khai báo thêm thư mục nào.'),
            sm.freq ? h('p', { class: 'muted small' }, `Quét toàn vẹn tệp định kỳ mỗi ${Math.round(+sm.freq / 3600 * 10) / 10 || sm.freq} giờ.`) : null,
            sm.off.filter(([p, k, v]) => (k === 'disabled' && v === 'yes') || (k === 'enabled' && v === 'no')).map(([p]) => h('div', { class: 'banner warn mt' }, h('span', {}, `Nhóm này TẮT mô-đun ${p} trên các máy của nhóm.`)))]),
          h('div', { class: 'card mt' }, h('h2', {}, h('span', {}, 'Máy trong nhóm ', h('span', { class: 'muted' }, V.num(d.agents.length)))),
            d.agents.length ? h('ul', { class: 'list' }, d.agents.map(a => h('li', {}, h('a', { class: 't', href: '#/may/' + a.id }, a.id + ' · ', raw(a.name)),
              admin && g !== 'default' ? h('button', { class: 'link', onclick: () => member(a.id, false) }, 'Gỡ khỏi nhóm') : null))) : h('p', { class: 'muted' }, 'Chưa có máy nào.'),
            admin && g !== 'default' && out.length ? h('details', { class: 'mt addm' }, h('summary', {}, `Thêm máy (${out.length} máy chưa thuộc nhóm)`), h('div', { class: 'ckgrid mt' }, picks), h('div', { class: 'actions' }, addBtn)) : null));
      }
    
      // ---------- Toàn vẹn tệp (FIM) ----------
      async function fim(view) {
        const f = {};
        const body = h('div');
        const load = async () => {
          const p = new URLSearchParams({ h: state.h }); for (const [k, v] of Object.entries(f)) if (v) p.set(k, v);
          const d = await api('fim?' + p);
          const n = (k) => (d.events.find(x => x.name === k) || { n: 0 }).n;
          const kpi = (k) => { const [name, cls] = V.FIM_EVENT[k]; return h('button', { class: 'card kpi ' + cls, onclick: () => { f.event = f.event === k ? '' : k; load(); } },
            h('div', { class: 'l' }, name), h('div', { class: 'n' }, V.num(n(k))), h('div', { class: 'h' }, f.event === k ? 'đang lọc — bấm để bỏ' : 'bấm để lọc')); };
          put(body,
            h('div', { class: 'grid g4' }, kpi('added'), kpi('modified'), kpi('deleted'),
              h('div', { class: 'card kpi low' }, h('div', { class: 'l' }, 'Tổng thay đổi'), h('div', { class: 'n' }, V.num(d.total)), h('div', { class: 'h' }, 'trong ' + state.me.ranges[d.hours] + ' qua'))),
            d.time ? h('div', { class: 'mt' }, chartCard('Thay đổi tệp theo thời gian', d.time, [{ name: 'Thêm mới', cls: 'c1', i: 0 }, { name: 'Sửa', cls: 'c2', i: 1 }, { name: 'Xoá', cls: 'c3', i: 2 }], { h: 190, w: 1180 })) : null,
            h('div', { class: 'grid g2 mt' },
              listCard('Máy có nhiều thay đổi', 'Máy', d.agents.map(x => [raw(host(x.name)), x.n, null, () => { f.agent = x.name; load(); }])),
              listCard('Tệp thay đổi nhiều nhất', '', d.paths.map(x => [raw(x.name), x.n, null, null]))),
            f.agent ? h('div', { class: 'chips mt' }, h('button', { class: 'chip', onclick: () => { delete f.agent; load(); } }, 'Máy: ', raw(f.agent), ' ×')) : null,
            h('div', { class: 'tablewrap mt' }, h('table', {}, h('thead', {}, h('tr', {}, ['Thời gian', 'Kiểu', 'Tệp', 'Máy', 'Chủ sở hữu'].map(t => h('th', {}, t)))),
              h('tbody', {}, d.items.length ? d.items.map(x => { const sc = x.syscheck || {}, [en, ec] = V.FIM_EVENT[sc.event] || ['Khác', 'low'];
                return h('tr', {}, h('td', { class: 'time' }, V.time(x.timestamp)), h('td', {}, h('span', { class: 'lv ' + ec }, en)), h('td', {}, h('code', { raw: true }, sc.path || '')),
                  h('td', {}, raw(x.agent && host(x.agent.name))), h('td', {}, raw(sc.uname_after || ''))); })
                : h('tr', {}, h('td', { colspan: 5, class: 'empty' }, 'Không có thay đổi tệp nào được ghi nhận.'))))),
            h('p', { class: 'muted small' }, 'Thay đổi không do quản trị viên chủ động (đặc biệt tệp .php, .sh mới trong thư mục web hoặc /etc) có thể là dấu hiệu bị cài mã độc.'));
        };
        put(view, body); await load();
      }
    
      // ---------- Tình trạng hệ thống ----------
      async function health(view) {
        const d = await api('health');
        const bad = sysProblems(d);
        const gb = (b) => { const u = b >= 1073741824 ? [1073741824, 'GB'] : b >= 1048576 ? [1048576, 'MB'] : [1024, 'KB']; return (b / u[0]).toLocaleString('vi-VN', { maximumFractionDigits: 1 }) + ' ' + u[1]; };
        const IDX = { green: ['Bình thường', 'đủ bản sao dự phòng'], yellow: ['Bình thường', 'chạy 1 máy chủ, không có bản sao dự phòng'], red: ['Lỗi', 'một phần dữ liệu không đọc được'] };
        const ix = d.indexer && (IDX[d.indexer.status] || ['Không rõ', '']);
        const spark = d.ingest ? (() => { const mx = Math.max(1, ...d.ingest.series.map(x => x[1]));
          return h('div', { class: 'spark', title: 'Số cảnh báo mỗi 5 phút trong 1 giờ qua' }, d.ingest.series.map(x => h('i', { style: `height:${Math.max(4, 100 * x[1] / mx)}%` }))); })() : null;
        put(view,
          h('div', { class: 'banner ' + (bad.length ? 'bad' : 'good') }, bad.length ? bad.join(' · ') : 'Mọi thành phần của VNCyberEye đang hoạt động bình thường.'),
          h('div', { class: 'grid g4 mt' },
            h('div', { class: 'card kpi ' + (d.manager ? 'ok' : 'crit') }, h('div', { class: 'l' }, 'Máy chủ phân tích'), h('div', { class: 'n' }, d.manager ? 'Đang chạy' : 'Không rõ'), h('div', { class: 'h' }, d.version ? 'Wazuh ' + d.version : '')),
            h('div', { class: 'card kpi ' + (ix ? (d.indexer.status === 'red' ? 'crit' : 'ok') : 'low') }, h('div', { class: 'l' }, 'Kho dữ liệu'), h('div', { class: 'n' }, ix ? ix[0] : 'Không rõ'), h('div', { class: 'h' }, ix ? ix[1] : 'cần tài khoản quản trị để xem')),
            h('div', { class: 'card kpi low' }, h('div', { class: 'l' }, 'Cảnh báo mỗi phút'), h('div', { class: 'n' }, d.ingest ? V.num(d.ingest.perMin) : '—'), h('div', { class: 'h' }, d.ingest && d.ingest.last ? 'mới nhất ' + V.ago(d.ingest.last) : 'trung bình 1 giờ qua'), spark),
            h('div', { class: 'card kpi ' + (d.agents && d.agents.disconnected ? 'high' : 'ok') }, h('div', { class: 'l' }, 'Máy giám sát'), h('div', { class: 'n' }, d.agents ? `${d.agents.active}/${d.agents.total}` : '—'), h('div', { class: 'h' }, d.agents ? `${d.agents.disconnected} mất kết nối · ${d.agents.never_connected} chưa kết nối` : ''))),
          h('div', { class: 'grid g2 mt' },
            card('Dung lượng lưu trữ', d.disk && d.disk.length ? h('ul', { class: 'list' }, d.disk.map(x => h('li', {}, h('span', { class: 't' }, h('b', {}, 'Ổ đĩa kho dữ liệu'),
              h('div', { class: 'score' }, h('div', { class: 'meter ' + (x.pct >= 85 ? 'bad' : x.pct >= 75 ? 'warn' : '') }, h('i', { style: `width:${x.pct}%` })), h('b', {}, x.pct + '%')),
              h('div', { class: 'muted small' }, `Đã dùng ${gb(x.used)} / ${gb(x.total)} · dữ liệu SOC chiếm ${gb(x.indices)}`)))))
              : h('p', { class: 'empty' }, 'Cần tài khoản quản trị để xem dung lượng.'),
              h('p', { class: 'muted small' }, 'Khi ổ đĩa vượt 85%, kho dữ liệu sẽ ngừng nhận cảnh báo mới. Xoá dữ liệu cũ theo chính sách lưu trữ hoặc mở rộng ổ đĩa trước khi tới ngưỡng.')),
            card('Tiến trình của máy chủ phân tích', d.manager ? h('ul', { class: 'list' }, Object.entries(d.manager)
              .sort((a, b) => (V.DAEMONS_REQUIRED.includes(b[0]) - V.DAEMONS_REQUIRED.includes(a[0])) || a[0].localeCompare(b[0])).map(([k, v]) => {
                const req = V.DAEMONS_REQUIRED.includes(k), on = v === 'running';
                return h('li', {}, h('span', { class: 't' }, V.DAEMONS[k] || raw(k), h('div', { class: 'muted small' }, h('code', { raw: true }, k), req ? ' · bắt buộc' : '')),
                  h('span', { class: 'st ' + (on ? 'on' : req ? 'off' : 'wait') }, on ? 'Đang chạy' : req ? 'Đã dừng' : 'Không dùng'));
              })) : h('p', { class: 'empty' }, 'Không đọc được trạng thái từ Wazuh.'))));
      }
    
      // ---------- Hướng dẫn ----------
      function guide(view) {
        put(view,
          h('div', { class: 'grid g2' },
            h('div', { class: 'card' }, h('h2', {}, 'Bắt đầu trong 5 phút'), h('ol', { class: 'steps' },
              h('li', {}, h('b', {}, '1. Xem Tổng quan'), 'Dải màu trên cùng cho biết có việc cần làm hay không. Bốn ô màu là số cảnh báo theo mức độ — bấm vào ô để xem danh sách.'),
              h('li', {}, h('b', {}, '2. Mở một cảnh báo'), 'Trong mục Cảnh báo, bấm vào một dòng: hệ thống giải thích sự việc bằng lời dễ hiểu và liệt kê các bước nên làm.'),
              h('li', {}, h('b', {}, '3. Lần theo nguồn'), 'Dùng nút "Mọi cảnh báo từ nguồn này" để xem toàn bộ hành vi của một địa chỉ IP hay một người dùng.'),
              h('li', {}, h('b', {}, '4. Kiểm tra máy'), 'Mục Máy giám sát cho biết máy nào còn gửi dữ liệu. Máy mất kết nối là máy không được bảo vệ.'))),
            h('div', { class: 'card' }, h('h2', {}, 'Mức độ cảnh báo'), h('ul', { class: 'list' },
              [[15, 'Nghiêm trọng (mức 15)', 'Sự cố nghiêm trọng nhất theo Wazuh. Xử lý ngay.'],
                [12, 'Cao (mức 12–14)', 'Sự cố có thể đã xảy ra: đăng nhập trái phép thành công, cố đưa tài liệu tối mật ra ngoài… Xử lý trong ngày.'],
                [7, 'Trung bình (mức 7–11)', 'Tấn công đang diễn ra hoặc hành vi đáng ngờ (ví dụ: dò mật khẩu ở mức 10). Theo dõi, lần theo nguồn.'],
                [0, 'Thấp (mức 0–6)', 'Thông tin ghi nhận, dùng làm ngữ cảnh khi điều tra.']]
                .map(([lv, t, d]) => h('li', {}, h('span', { class: 't' }, lvBadge(lv), ' ', h('b', {}, t), h('div', { class: 'muted small' }, d))))))),
          h('div', { class: 'card', style: 'margin-top:16px' }, h('h2', {}, 'Kịch bản kiểm tra phát hiện'),
            h('p', { class: 'muted' }, 'Chạy kịch bản tấn công mô phỏng trong môi trường thử để kiểm tra hệ thống phát hiện đúng. Bấm "Tìm dấu vết" để mở danh sách cảnh báo liên quan.'),
            h('ul', { class: 'list' }, V.SCENARIOS.map(([n, t, d, f]) => h('li', {},
              h('span', { class: 't' }, h('b', {}, `Kịch bản ${n} — ${t}`), h('div', { class: 'muted small' }, d)),
              h('button', { class: 'btn', onclick: () => go('canh-bao', Object.assign({ min: 0 }, f)) }, 'Tìm dấu vết'))))),
          h('div', { class: 'card', style: 'margin-top:16px' }, h('h2', {}, 'Từ ngữ'), h('dl', { class: 'kv' },
            h('dt', {}, 'Cảnh báo'), h('dd', {}, 'Một sự kiện khớp với luật phát hiện (ví dụ: đăng nhập sai 8 lần trong 2 phút).'),
            h('dt', {}, 'Máy giám sát'), h('dd', {}, 'Máy có cài phần mềm thu thập (Wazuh agent) gửi log và trạng thái về hệ thống.'),
            h('dt', {}, 'MITRE ATT&CK'), h('dd', {}, 'Bộ phân loại chuẩn quốc tế về các giai đoạn và kỹ thuật tấn công.'),
            h('dt', {}, 'IP nguồn'), h('dd', {}, 'Địa chỉ của máy gây ra sự kiện — thường là kẻ tấn công hoặc máy bị nhiễm.'),
            h('dt', {}, 'Bản ghi gốc'), h('dd', {}, 'Dòng log nguyên bản do thiết bị ghi lại, giữ nguyên để làm bằng chứng.'))));
      }
    
    })();
    
  }
  var loaded = false;
  var mods = { 0: function (module, exports) {
    exports.plugin = function () { return {
      setup: function (core) {
        var cat = { id: 'vncybereye', label: 'VNCyberEye', order: -100, euiIconType: pub() + 'mark.svg' };   // đứng đầu menu
        PAGES.forEach(function (p, i) {
          // chromeless: ẩn khung gốc của Wazuh trên trang VNCyberEye (trang có khung riêng); rời sang trang Wazuh thì khung gốc hiện lại
          core.application.register({ id: 'vce-' + p[0], title: p[1], category: cat, order: i + 1, navLinkStatus: p[2] ? 3 : 0, chromeless: true,
            mount: function (params) {
              if (!loaded) { libs(); loaded = true; } css();
              return core.getStartServices().then(function (s) { return window.__VCE.mount(s[0], p[0], params.element, pub()); });
            } });
        });
        return {};
      },
      // Trên các trang gốc của Wazuh ("Wazuh nâng cao"): nút "Về VNCyberEye" ở thanh đầu để quay lại (trang VNCyberEye không có thanh này)
      start: function (core) {
        try {
          core.chrome.navControls.registerLeft({ order: 1, mount: function (el) {
            var a = document.createElement('a');
            a.href = core.http.basePath.prepend('/app/vce-tong-quan'); a.className = 'vce-back'; a.textContent = '\u2190 V\u1ec1 VNCyberEye';
            a.title = 'Quay l\u1ea1i giao di\u1ec7n VNCyberEye';
            a.style.cssText = 'display:inline-flex;align-items:center;height:32px;padding:0 12px;margin:0 8px;background:#0f62fe;color:#fff;font-weight:600;font-size:14px;text-decoration:none;white-space:nowrap';
            a.addEventListener('click', function (e) { if (e.button === 0 && !e.metaKey && !e.ctrlKey && !e.shiftKey) { e.preventDefault(); core.application.navigateToApp('vce-tong-quan'); } });
            el.appendChild(a);
            return function () { if (a.parentNode) a.parentNode.removeChild(a); };
          } });
        } catch (e) { /* phiên bản OSD không có navControls: vẫn còn mục VNCyberEye trong menu trái */ }
        return {};
      }, stop: function () {} }; };
  } };
  function req(id) { var m = { exports: {} }; mods[id](m, m.exports); return m.exports; }
  __osdBundles__.define('plugin/vncybereye/public', req, 0);
})();

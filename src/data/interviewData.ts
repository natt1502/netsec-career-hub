import type { DemoScriptPhase, InterviewQuestion } from '../types/hub';

export const DEMO_SCRIPT_PHASES: DemoScriptPhase[] = [
  {
    minuteRange: '0:00 – 0:45',
    title: 'Mở bài & Bối cảnh 3 lớp phòng thủ',
    action: 'Mở sẵn trang chủ NetSec Career Hub trên Cloudflare Pages.',
    spokenCue:
      '“Em chọn hướng thực chiến thay vì làm web CRUD: tự viết bộ 3 công cụ Python bao phủ đủ 3 lớp công việc của SOC Tier 1 & Network Support: Đường truyền (NetDiag) → Gói tin nhị phân (PacketGuard) → Nhật ký máy chủ (LogGuard).”',
  },
  {
    minuteRange: '0:45 – 2:10',
    title: 'Demo 1: PacketGuard & LogGuard (Tấn công Mạng & Web/SSH)',
    action: 'Bấm mở 2 Demo HTML (/demos/packet-guard.html và /demos/log-guard.html).',
    spokenCue:
      '“Ở PacketGuard em dùng struct đọc trực tiếp .pcapng không cần Npcap để bắt Port Scan, ARP Spoofing. Sang LogGuard em dùng cửa sổ trượt 5 phút chống đếm trùng OpenSSH và giải mã URL 2 vòng để bắt SQLi và ca SSH_COMPROMISE lúc 02:14 sáng.”',
  },
  {
    minuteRange: '2:10 – 3:30',
    title: 'Demo 2: NetDiag & Xưởng VLSM/Incident Report',
    action: 'Bấm mở /demos/net-diag.html rồi chuyển sang tab Xưởng Công Cụ.',
    spokenCue:
      '“Khi người dùng báo mất mạng, NetDiag tự đo từ Gateway nội bộ lên WAN/Jitter, DNS, cổng nhạy cảm 3389 và hạn SSL/TLS, sau đó em có thể xuất ngay Báo cáo Sự cố Markdown hoặc chia VLSM theo đúng RFC 3021.”',
  },
  {
    minuteRange: '3:30 – 5:00',
    title: 'Chốt hạ: Kiểm thử & Giá trị mang lại cho đội ngũ',
    action: 'Chỉ vào bộ đếm 104 pytest xanh (42 + 37 + 25) & Sổ Playbook.',
    spokenCue:
      '“Cả 3 tool đều có kiểm thử tự động, chặn Command Injection và XSS ở báo cáo. Nhờ vậy ngày đầu vào thực tập em có thể bắt tay ngay vào kiểm tra ticket mạng, đọc Wireshark và triage log thay vì học lại từ con số 0.”',
  },
];

export const INTERVIEW_QUESTIONS: InterviewQuestion[] = [
  {
    id: 'q1',
    category: 'packet-guard',
    categoryLabel: 'PacketGuard',
    question: 'Tại sao kẻ tấn công quét cổng (Port Scan) lại gửi cờ SYN mà không bắt tay 3 bước đầy đủ?',
    shortAnswer:
      'Đây là kỹ thuật Half-open SYN Scan: gửi SYN xong nhận SYN-ACK là biết cổng mở rồi gửi RST ngắt ngay, nhanh hơn và tránh bị log ứng dụng ở tầng 7 ghi nhận.',
    keyPoints: ['Cổng mở trả SYN-ACK', 'Cổng đóng trả RST-ACK', 'Trong PacketGuard: đếm SYN không kèm ACK >= 15 cổng đích khác nhau'],
    followUpTrap: 'Nếu hỏi thêm: IDS/Firewall có thấy không? Trả lời: CÓ, tầng mạng L3/L4 vẫn thấy toàn bộ gói SYN.',
  },
  {
    id: 'q2',
    category: 'packet-guard',
    categoryLabel: 'PacketGuard',
    question: 'Trong PacketGuard, làm sao không bắt nhầm gói Pure ACK thành TCP Retransmission?',
    shortAnswer:
      'Gói Pure ACK không mang dữ liệu nên không tăng Sequence Number. Chỉ kiểm tra trùng Sequence Number trên cùng 4-tuple khi gói có payload (tcp_payload_len > 0) và reset tập seen khi thấy gói SYN mới.',
    keyPoints: ['Pure ACK có payload = 0', '4-tuple: src_ip, src_port, dst_ip, dst_port', 'Reset tập seq khi kết nối mới bắt đầu (SYN)'],
    followUpTrap: 'Nhấn mạnh mình đã xử lý lỗi trùng cổng (Port Reuse) bằng cách reset theo cờ SYN.',
  },
  {
    id: 'q3',
    category: 'packet-guard',
    categoryLabel: 'PacketGuard',
    question: 'Vì sao khi đọc header IPv4 và TCP bằng struct không được cắt cứng 20 byte?',
    shortAnswer:
      'Vì header IPv4 và TCP có thể chứa phần Options (như MSS, Timestamp, SACK). Phải đọc trường IHL (4 bit thấp byte đầu) * 4 và Data Offset * 4 để tính đúng độ dài header thực.',
    keyPoints: ['IHL tối thiểu là 5 → 20 bytes, tối đa 15 → 60 bytes', 'Nếu cắt cứng 20 byte sẽ giải mã sai cổng và payload tầng trên'],
    followUpTrap: 'Ngoài ra Ethernet còn có thể chèn thêm tag VLAN 802.1Q (0x8100) dài 4 byte.',
  },
  {
    id: 'q4',
    category: 'packet-guard',
    categoryLabel: 'PacketGuard',
    question: 'PacketGuard phát hiện ARP Spoofing bằng cách nào và thực tế ngăn chặn ra sao?',
    shortAnswer:
      'Trong bảng ARP, phát hiện cùng 1 địa chỉ IP nhưng có từ 2 địa chỉ MAC khác nhau tuyên bố sở hữu. Trên Switch thật, ngăn bằng DHCP Snooping + Dynamic ARP Inspection (DAI).',
    keyPoints: ['ARP hoạt động ở L2, không có cơ chế xác thực tự thân', 'Gây tấn công Man-in-the-Middle trong LAN'],
    followUpTrap: 'Đừng quên nhắc tới ngoại lệ: thiết bị chạy VRRP/HSRP hoặc thay card mạng mới cũng có thể đổi MAC hợp lệ.',
  },
  {
    id: 'q5',
    category: 'packet-guard',
    categoryLabel: 'PacketGuard',
    question: 'Nếu người dùng truy cập HTTPS thay vì HTTP, PacketGuard có đọc được mật khẩu không?',
    shortAnswer:
      'Không. HTTPS mã hóa toàn bộ tầng 7 qua TLS nên payload là ciphertext. Lúc đó SOC dùng metadata: DNS query, TLS SNI, JA3/JA4 fingerprint, chứng chỉ bất thường hoặc giải mã TLS ở Proxy doanh nghiệp.',
    keyPoints: ['Không thấy đường dẫn URL hay body POST trên đường dây', 'Vẫn thấy IP đích, Port 443, SNI và lưu lượng bất thường'],
    followUpTrap: 'Tránh nói "TLS mã hóa luôn cả IP đích" — IP và Port ở L3/L4 vẫn nhìn thấy rõ.',
  },
  {
    id: 'q6',
    category: 'log-guard',
    categoryLabel: 'LogGuard',
    question: 'Tại sao LogGuard dùng cửa sổ trượt 5 phút (Sliding Window 300s) thay vì đếm tổng số lần sai?',
    shortAnswer:
      'Trong file log dài 1 tháng, nhân viên gõ nhầm mật khẩu 6 lần rải rác các tuần không phải tấn công. Dùng deque trượt 300 giây bắt đúng các đợt dồn dập (burst) với độ phức tạp O(N), giảm báo giả.',
    keyPoints: ['Chuẩn hóa timestamp về UTC+7 trước khi so', 'Tối ưu O(N) khi trượt con trỏ trái'],
    followUpTrap: 'Nhắc thêm cần cẩn thận Log Syslog RFC 3164 không ghi năm → phải xử lý khéo đoạn chuyển giao Dec → Jan.',
  },
  {
    id: 'q7',
    category: 'log-guard',
    categoryLabel: 'LogGuard',
    question: 'F5 nhầm trang /favicon.ico bị 404 30 lần có bị LogGuard báo nhầm là quét thư mục (Dir Scan) không?',
    shortAnswer:
      'Không, vì luật DIR_SCAN_404 đếm số đường dẫn URL duy nhất (distinct paths >= 15) trong 5 phút chứ không đếm tổng số lượt 404.',
    keyPoints: ['30 lần vào 1 đường dẫn → distinct = 1', 'Gobuster/FFUF thử hàng trăm path khác nhau → báo động ngay'],
    followUpTrap: 'Cần loại bỏ hoặc chuẩn hóa query string nếu scanner thay đổi tham số rác.',
  },
  {
    id: 'q8',
    category: 'log-guard',
    categoryLabel: 'LogGuard',
    question: 'OpenSSH hay ghi cả "Invalid user" lẫn "Failed password" cho 1 lần thử sai — làm sao không đếm gấp đôi?',
    shortAnswer:
      'LogGuard theo dõi cặp (src_ip, src_port) và mốc thời gian trong vòng ±10 giây để gộp 2 dòng nhật ký của cùng 1 lần thử thành 1 sự kiện thất bại duy nhất.',
    keyPoints: ['Tránh làm sai ngưỡng Brute-force', 'Chống bị kẻ xấu lợi dụng làm nhiễu báo cáo'],
    followUpTrap: 'Đây là chi tiết cho thấy bạn thực sự đọc kỹ log thật chứ không chỉ chạy regex mẫu.',
  },
  {
    id: 'q9',
    category: 'log-guard',
    categoryLabel: 'LogGuard',
    question: 'Tại sao cần giải mã URL 2 vòng (unquote_plus) trước khi quét chữ ký SQLi/XSS?',
    shortAnswer:
      'Attacker thường dùng Double URL Encoding (như %252e%252e%252f → %2e%2e%2f → ../) để qua mặt regex đơn giản. Nhưng phải giới hạn độ dài chuỗi đầu vào (<= 4096 ký tự) tránh tốn CPU.',
    keyPoints: ['Bắt được bypass mã hóa kép', 'Phòng thủ gốc ở tầng app vẫn là Parameterized Queries & Output Encoding'],
    followUpTrap: 'Nhắc rõ quy định chống XSS trong file report.html bằng Jinja2 autoescape.',
  },
  {
    id: 'q10',
    category: 'log-guard',
    categoryLabel: 'LogGuard',
    question: 'Thấy cảnh báo SSH_COMPROMISE (fail nhiều lần rồi Accepted) — 3 bước xử lý đầu tiên của em là gì?',
    shortAnswer:
      '1) Kiểm tra phiên đang giữ kết nối (who, w, ss -tp) và chụp log bằng chứng; 2) Khóa tạm tài khoản & chặn IP nguồn trên Firewall; 3) Rà ~/.ssh/authorized_keys, crontab, user mới.',
    keyPoints: ['Cô lập trước khi làm sạch sâu để giữ bằng chứng', 'Chặn nguồn không cho tải thêm mã độc'],
    followUpTrap: 'Đừng quên kiểm tra nếu chỉ là đồng nghiệp quên tắt script sync dùng sai pass trước đó!',
  },
  {
    id: 'q11',
    category: 'net-diag',
    categoryLabel: 'NetDiag',
    question: 'Vì sao khi user báo "không vào được web", bước 1 luôn ping Default Gateway trước khi ping 1.1.1.1?',
    shortAnswer:
      'Để khoanh vùng lỗi nhanh: Gateway rớt là lỗi nội bộ (dây cáp, Wi-Fi, IP tĩnh, Switch). Gateway 0% loss mà WAN rớt là lỗi từ Router/Modem ra ngoài ISP.',
    keyPoints: ['Tách biệt LAN vs WAN trong chưa tới 5 giây', 'Tránh đổ lỗi cho nhà mạng khi dây mạng phòng bị lỏng'],
    followUpTrap: 'Nếu Gateway chặn ICMP thì chuyển sang kiểm tra bảng ARP (arp -a) xem có học được MAC Gateway không.',
  },
  {
    id: 'q12',
    category: 'net-diag',
    categoryLabel: 'NetDiag',
    question: 'Jitter là gì, khác gì Latency (độ trễ) và ảnh hưởng thế nào tới hệ thống thực tế?',
    shortAnswer:
      'Latency là thời gian gói tin đi và về (RTT), còn Jitter là độ dao động giữa các gói liên tiếp. Jitter cao làm cuộc gọi VoIP/Teams giật tiếng và phiên SSH bị khựng nặng.',
    keyPoints: ['Công thức trong NetDiag: trung bình |RTT[i] - RTT[i-1]|', 'Wi-Fi nhiễu hoặc nghẽn upload làm Jitter tăng vọt'],
    followUpTrap: 'Speedtest tốc độ cao vẫn có thể giật họp online nếu Jitter cao (Bufferbloat).',
  },
  {
    id: 'q13',
    category: 'net-diag',
    categoryLabel: 'NetDiag',
    question: 'Ping 1.1.1.1 thông 0% loss nhưng mở web bất kỳ đều lỗi không tìm thấy trang — nguyên nhân ở đâu?',
    shortAnswer:
      'Tầng mạng L3 ra Internet hoạt động bình thường; sự cố nằm ở khâu phân giải tên miền DNS (DNS server treo, sai cấu hình, cache bẩn hoặc Firewall chặn cổng UDP/TCP 53).',
    keyPoints: ['Test nhanh bằng nslookup / Resolve-DnsName tới 1.1.1.1', 'Xóa cache DNS bằng ipconfig /flushdns'],
    followUpTrap: 'Cũng kiểm tra xem trình duyệt có bật nhầm Proxy hoặc DoH bị công ty chặn hay không.',
  },
  {
    id: 'q14',
    category: 'net-diag',
    categoryLabel: 'NetDiag',
    question: 'Tại sao khi viết API gọi lệnh ping không được truyền shell=True trong Python subprocess?',
    shortAnswer:
      'Truyền shell=True với chuỗi ghép từ input người dùng sẽ tạo lỗ hổng OS Command Injection (VD nhập "1.1.1.1 & calc.exe"). NetDiag chặn bằng validate_target_host + shell=False.',
    keyPoints: ['Validate theo chuẩn IPv4/IPv6 hoặc hostname RFC 1123', 'Truyền command dưới dạng list tham số'],
    followUpTrap: 'Nhắc thêm cả trường hợp Argument Injection nếu hostname bắt đầu bằng dấu gạch ngang "-".',
  },
  {
    id: 'q15',
    category: 'net-diag',
    categoryLabel: 'NetDiag',
    question: 'Dải mạng /31 có gán được cho thiết bị không? Khi chia VLSM vì sao chia từ phòng nhiều host nhất trước?',
    shortAnswer:
      'Theo RFC 3021, /31 gán được đúng 2 IP cho đường nối Point-to-Point giữa 2 router. Chia từ lớn xuống nhỏ để mỗi khối căn đúng bội số 2^k, tránh phân mảnh khiến dải lớn sau này không đủ chỗ.',
    keyPoints: ['/32 là host route đơn lẻ (1 IP)', 'Khối /26 bắt đầu ở bội 64 (.0, .64, .128, .192)'],
    followUpTrap: 'Nếu phỏng vấn Cisco cũ trước RFC 3021 vẫn dùng /30 (2 IP usable) — nên biết nói cả hai.',
  },
  {
    id: 'q16',
    category: 'net-diag',
    categoryLabel: 'NetDiag',
    question: 'Nếu thấy cổng 3389 (RDP) hoặc 445 (SMB) mở công khai trên server khách hàng, em khuyến nghị gì?',
    shortAnswer:
      'Báo động mức HIGH: đề xuất đóng ngay cổng 3389/445 trên Firewall biên, chỉ cho phép nhân viên RDP thông qua VPN nội bộ có MFA hoặc Bastion Host giới hạn IP.',
    keyPoints: ['RDP hở dễ bị Brute-force mật khẩu yếu', 'SMB 445 hở là đường lây Ransomware cực nhanh'],
    followUpTrap: 'Hỏi lại có service quản trị từ xa hợp lệ đang dùng không trước khi chặn đột ngột làm mất quyền điều khiển.',
  },
  {
    id: 'q17',
    category: 'situational',
    categoryLabel: 'Tình huống thực tế',
    question: 'Em dùng AI rất nhiều để làm dự án này — làm sao công ty tin là em hiểu thật chứ không chỉ copy-paste?',
    shortAnswer:
      'Em coi AI như kỹ sư cộng sự để dựng nhanh, nhưng luôn bắt buộc hiểu kiến trúc 3 công cụ, tự kiểm chứng bằng 104 pytest thật, và có thể giải thích từng luật (IHL*4, Sliding Window, L3 vs L7) ngay trên bảng trắng.',
    keyPoints: ['Chủ động giữ quy mô code gọn đọc được từng dòng', 'Biết rõ giới hạn của tool (VD: không đọc được nội dung HTTPS mã hóa)'],
    followUpTrap: 'Tuyệt đối không chém gió các khái niệm mình chưa đọc trong code.',
  },
  {
    id: 'q18',
    category: 'situational',
    categoryLabel: 'Tình huống thực tế',
    question: 'Ca trực nửa đêm có 20 cảnh báo đổ về cùng lúc — em ưu tiên cái nào trước?',
    shortAnswer:
      'Ưu tiên theo mức độ tác động & xác thực thành công: 1) Dấu hiệu đã xâm nhập thành công (SSH_COMPROMISE, truy cập 200 vào /.env); 2) Gián đoạn dịch vụ sống (TLS hết hạn, mất WAN toàn chi nhánh); 3) Nhiễu quét tự động đã bị chặn.',
    keyPoints: ['Thành công quan trọng hơn thử thất bại', 'Hệ thống chứa dữ liệu nhạy cảm ưu tiên hơn máy test'],
    followUpTrap: 'Luôn ghi nhận log ngắn gọn (Incident Ticket) khi bàn giao ca sáng.',
  },
  {
    id: 'q19',
    category: 'situational',
    categoryLabel: 'Tình huống thực tế',
    question: 'Lần đầu gặp lỗi ngoài đời thực mà Google/ChatGPT chưa ra đáp án ngay, em xử lý thế nào?',
    shortAnswer:
      'Đi từ gốc mô hình 7 tầng (Layer 1 cáp/link → IP/ARP → Route/Ping → TCP/Firewall → DNS/TLS → App log), dựng tái hiện nhỏ nhất, đọc log thật thay vì đoán mò rồi mới hỏi Senior kèm đầy đủ thông số đã đo.',
    keyPoints: ['Hỏi Senior kèm lệnh đã chạy & kết quả thật (không hỏi chung chung "nó bị lỗi rồi")'],
    followUpTrap: 'Đây là điểm phân biệt thực tập sinh có tư duy hệ thống với người làm theo cảm tính.',
  },
  {
    id: 'q20',
    category: 'situational',
    categoryLabel: 'Tình huống thực tế',
    question: 'Trong 3 tháng thực tập đầu tiên, em muốn đóng góp gì cụ thể cho team?',
    shortAnswer:
      'Tháng 1: nắm vững quy trình ticket, sơ đồ VLAN/Firewall và log của công ty; Tháng 2: trực triage cảnh báo cơ bản giảm tải cho Senior; Tháng 3: tự động hóa 1 tác vụ kiểm tra lặp đi lặp lại bằng Python/PowerShell.',
    keyPoints: ['Thái độ cầu thị, ghi chép chuẩn xác, tôn trọng quy trình thay đổi (Change Management)'],
    followUpTrap: 'Không hứa làm được hệ thống lớn ngay; tập trung vào sự tin cậy và tiến bộ rõ rệt từng tuần.',
  },
];

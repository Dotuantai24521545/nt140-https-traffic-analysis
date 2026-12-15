### BÁO CÁO CUỐI KỲ  /  NT140  /  ĐỀ TÀI 07

# Nghiên cứu và giả lập giao tiếp Command and Control

Đỗ Tuấn Tài · MSSV 24521545

Phân tích PCAP Host-only, thực nghiệm HTTPS và demo tích hợp Windows–Ubuntu

### Tóm tắt

Báo cáo nghiên cứu dấu vết thời gian, kích thước, chiều và đích trong giao tiếp được mã hóa. Bằng chứng chức năng beacon và ECHO đến từ PCAP cùng nhật ký đã lưu trên Windows và Ubuntu. Các phép đo mới dùng dịch vụ HTTPS cục bộ có phản hồi cố định và dữ liệu mẫu do client gửi. Chúng kiểm tra ảnh hưởng của nhịp gửi và kích thước dữ liệu bằng phép đo có thể tái lập.

Thực nghiệm Windows–Ubuntu trên 24 khối cho thấy IQR của khoảng gửi ở lịch jitter cao hơn lịch 5 giây cố định với trung vị chênh lệch 0,950 giây. Đối chứng dịch vụ hợp lệ được dùng để đánh giá giới hạn của dấu hiệu định kỳ. Kết quả chính nằm ở mục 10.

Bằng chứng, bảng và chương trình tái lập đi kèm trong thư mục NT140_CuoiKy.

## 1. Tổng quan và mục tiêu

Command and Control mô tả việc trao đổi giữa hệ thống điều khiển và endpoint đã bị xâm nhập. Trong mô hình tập trung, các endpoint liên lạc với một dịch vụ. Trong mô hình ngang hàng, các nút có thể chuyển tiếp thông tin. Một vòng đời điển hình gồm thiết lập liên lạc, nhận diện, trao đổi tác vụ và kết quả, duy trì và kết thúc hoặc phục hồi liên lạc.

Polling là cơ chế endpoint chủ động hỏi theo lịch. Kết nối duy trì là một cách trao đổi qua kênh đang mở. Đây là các khái niệm riêng với giao thức. MITRE ATT&CK ghi nhận HTTP/S và WebSocket, DNS, thư điện tử cùng các nhóm khác [1–4]. Báo cáo tập trung vào HTTPS vì cùng một kênh có thể mang bản tin nhỏ và dữ liệu lớn, đồng thời cho phép nghiên cứu metadata khi nội dung được bảo vệ bởi TLS [5–6].

| Yêu cầu | Cách khảo sát | Bằng chứng |
| --- | --- | --- |
| Kiến trúc và vòng đời | Tổng quan tập trung, ngang hàng và polling | Mục 1–2 và slide 3–5 |
| Beacon và trao đổi kết quả | Đối chiếu PCAP và log ECHO lịch sử | Mục 3 và Bang_chung_demo.html |
| Truyền dữ liệu có kiểm soát | Client chủ động gửi dữ liệu mẫu cố định | Mục 5 và file-samples |
| Timing, kích thước, chiều, đích | Thống kê PCAP và log thời điểm bắt đầu gửi | Mục 3–5 và CSV |
| Interval và jitter | 5, 10, 20 giây và lịch 4–6 giây | Mục 4 và interval |
| Phát hiện và hạn chế | Phân tích đối chứng và đề xuất nhiều tín hiệu | Mục 6 |

### Câu hỏi nghiên cứu

Trong cùng cửa sổ đo, thay interval hoặc mức biến thiên làm thay đổi nhịp và số byte ra sao? Khi gửi dữ liệu mẫu lớn hơn, dấu vết hai chiều có thay đổi không? Tính định kỳ có thể xuất hiện trong lưu lượng hợp lệ đến mức nào?

## 2. Thiết kế và phương pháp đo

### Topology Host-only đã dùng

| Điểm quan sát | Kết nối | Đích |
| --- | --- | --- |
| Ubuntu VM · 192.168.45.10
Wireshark trên enp0s3 | VirtualBox Host-only
HTTPS qua TCP | Windows · 192.168.45.1:8443 |

Host-only nối VM và host qua mạng ảo. Host vẫn giao tiếp được với VM, nên phạm vi truy cập còn phụ thuộc cấu hình host và các adapter đang bật [7]. Hai PCAP đã lưu đến từ môi trường này.

### Kiến trúc và trình tự thực nghiệm mới

| Bước | Thành phần và dữ liệu |
| --- | --- |
| Thiết lập | Client 127.0.0.1 → điểm quan sát byte → dịch vụ HTTPS 127.0.0.1. Dùng chứng chỉ thử nghiệm có SAN đúng IP. |
| Làm nóng | Bắt tay TLS 1.3 và một heartbeat trước khi mở cửa sổ đo. |
| Gửi và nhận | Client gửi heartbeat 64 byte hoặc mẫu sinh sẵn. Dịch vụ trả phản hồi cố định hoặc SHA-256. |
| Đo và kết thúc | Log monotonic ghi mốc gửi/nhận. Điểm đo ghi thời điểm, chiều và số byte TLS. Đóng kết nối sau cửa sổ đo. |

### Phép đo

Khoảng gửi Δt lấy từ hai lần bắt đầu gửi liên tiếp trên cùng đồng hồ monotonic [8]. CV là độ lệch chuẩn mẫu chia trung bình từng phiên. Thời gian phản hồi ứng dụng tính từ trước thao tác gửi đến khi đọc hết phản hồi. Số byte mới là byte luồng TLS tại điểm đo. Kích thước frame và flow được đọc riêng từ PCAP Host-only. Hai đơn vị phản ánh hai tầng khác nhau.

Thực hiện ba khối lặp 120 giây. Mỗi khối chạy bốn lịch đồng thời qua kết nối riêng đến cùng dịch vụ, với payload như nhau. Thiết kế này rút ngắn thời gian và cho từng lịch cùng điều kiện tải chung, nhưng có thể tạo nhiễu do chia sẻ CPU. Dữ liệu 120 giây là thực nghiệm quy mô nhỏ, ngắn hơn phương án 10 phút ban đầu.

## 3. Bằng chứng chức năng từ PCAP đã lưu

| PCAP | Frame TCP 8443 | Frame min–max | Byte đến / từ đích | FIN / RST |
| --- | --- | --- | --- | --- |
| demo-https-full.pcapng | 114 | 54–1442 B | 7.554 / 8.024 | 2 / 2 |
| demo-https-close-check.pcapng | 76 | 66–1442 B | 5.087 / 5.938 | 2 / 0 |

Mỗi PCAP có một flow TCP theo cặp địa chỉ/cổng hai chiều. Trong demo-https-full, cổng nguồn của client là 56518. Trong demo-https-close-check, cổng nguồn là 56520. Đích cả hai là 192.168.45.1:8443. Byte tính theo độ dài frame gốc trong PCAP, gồm header và gói xác nhận.

Nhật ký xác nhận TLS 1.3, đăng ký thành công và 6 beacon trong phiên close-check. Ở beacon số 3, phản hồi mang TASK-001. Dòng /result cùng mã tác vụ có kết quả CHECK-CLOSE và trạng thái completed. PCAP dùng để đối chiếu chiều và kích thước, còn tên tác vụ và kết quả đến từ log ứng dụng.

Hai phiên có 12 và 6 beacon nên bảng phản ánh từng lần chạy. FIN/RST là kiểm tra cách đóng phiên. Các timestamp của log cũ được ghi sau phản hồi, vì vậy dùng chúng để mô tả nhịp ghi nhận. Phép đo khoảng bắt đầu gửi dùng log monotonic mới ở mục 4.

Tệp A5.pcap có 74 frame và 0 frame IPv4/TCP khớp cổng 8443. Lần kết nối cũ ghi nhận timeout. Dữ liệu này được giữ làm dấu vết của lượt thất bại và loại khỏi tất cả phép so sánh. Nguyên nhân timeout vẫn chưa được xác định.

Bộ phân tích offline giữ số thứ tự frame, thời gian tương đối, 4 trường địa chỉ/cổng, độ dài frame, payload TCP và cờ TCP. Có thể kiểm tra lại các tổng bằng bộ lọc tcp.port == 8443 trong Wireshark. Hai PCAP chính có 0 frame cắt ngắn theo độ dài ghi trong file.

### Đối chiếu log hai phía theo phiên, số thứ tự và mã tác vụ

| Phiên | Beacon client / server | Beacon giao ECHO | Kết quả |
| --- | --- | --- | --- |
| full | 12 / 12 | #4 · TASK-002 | DEMO-FINAL · completed |
| close-check | 6 / 6 | #3 · TASK-001 | CHECK-CLOSE · completed |

Từ lúc server ghi hàng đợi tới lúc server ghi phản hồi mang tác vụ là 3,630 giây ở phiên full và 0,538 giây ở close-check. Hai mốc đều lấy trên server. Chúng phản ánh thời gian chờ đến lượt polling, gồm thời điểm ghi log, và chưa đủ để ước lượng phân bố thời gian chờ. Server của close-check có dòng /end, còn log client của phiên này thiếu dòng đó.

Nhóm frame có TCP payload theo ranh giới im lặng trên 1 giây cho 12 cụm ở phiên full và 6 cụm ở close-check. Trung vị khoảng giữa các cụm lần lượt là 5,007 và 5,008 giây. Kết quả giữ nguyên với ngưỡng 0,5 và 2 giây trên hai trace. Đây là tương quan với nhịp beacon trong log. Bắt tay, đăng ký và nhiều bản tin gần nhau có thể nằm trong cùng cụm.

## 4. Ảnh hưởng của interval và jitter

| Pilot 60 giây | Số yêu cầu | Khoảng gửi TB | TLS gửi (byte) | TLS nhận (byte) |
| --- | --- | --- | --- | --- |
| 5 giây | 12 | 5,000 s | 2.472 | 1.884 |
| 10 giây | 6 | 10,000 s | 1.236 | 942 |

Hình 1. Tổng byte TLS hai chiều trong cửa sổ pilot 60 giây. Nguồn du_lieu/pilot/summary.csv.

| Lịch | Lượt gửi / 120 s¹ | Δt TB (s)² | CV (%)² | TLS gửi / nhận (byte)¹ |
| --- | --- | --- | --- | --- |
| 5 giây | 24 | 5,000 | 0,013 | 4.944 / 3.768 |
| 10 giây | 12 | 10,000 | 0,004 | 2.472 / 1.884 |
| 20 giây | 6 | 20,000 | 0,002 | 1.236 / 942 |
| Biến thiên 4–6 giây | 24–25 | 4,969 | 11,467 | 4.944–5.150 / 3.768–3.925 |

¹ Min–max qua 3 lượt nếu các giá trị khác nhau. ² Trung bình của 3 thống kê được tính riêng theo từng lượt. Δt lấy từ log bắt đầu gửi.

Với payload và cửa sổ đo giữ cố định, lịch gửi thưa hơn tạo ít yêu cầu và ít byte TLS hơn. Lịch biến thiên tạo CV cao hơn lịch cố định gần 5 giây. So sánh này mô tả ảnh hưởng của cấu hình lịch trong mô hình. Độ lớn của khác biệt có thể thay đổi theo triển khai và điều kiện tải.

## 5. Truyền dữ liệu mẫu có kiểm soát

| Mẫu | Khớp SHA-256 | TLS gửi (byte)¹ | TLS nhận (byte)¹ | Trung vị phản hồi (ms)² |
| --- | --- | --- | --- | --- |
| 10 KiB | 3/3 | 10.382 | 220 | 1,46 |
| 100 KiB | 3/3 | 102.675 | 220 | 2,86 |
| 1024 KiB | 3/3 | 1.050.106 | 220 | 12,69 |

¹ Trung vị theo từng bộ 3 lần đo. ² Trung vị thời gian phản hồi ứng dụng, tính từ trước thao tác gửi đến khi đọc hết phản hồi. Mốc này bao gồm quá trình xử lý phía nhận.

Client sinh dữ liệu công khai xác định trước ở một trong ba kích thước. Dịch vụ nhận kiểm tra số byte và so nội dung với mẫu được sinh lại, rồi trả SHA-256. Phía gửi đối chiếu hash trước khi ghi accepted. Trình thử nghiệm giữ giới hạn ở 1 MiB và dùng dữ liệu sinh trong bộ nhớ.

Cỡ mẫu tăng chủ yếu làm tăng byte TLS phía client gửi. Phản hồi SHA-256 giữ nguyên độ dài nên byte chiều ngược lại gần như không đổi trong bộ thử. Đây là một ví dụ về dấu vết bất đối xứng chiều truyền mà không cần đọc nội dung TLS tại điểm quan sát.

Phép đo phản hồi cục bộ hữu ích để so sánh nội bộ giữa các cỡ mẫu. Với ba lần lặp trên một host, kết quả chưa đủ đại diện cho tốc độ truyền Internet hoặc tải dài. Các file JSON ghi kích thước, hash, kết quả kiểm tra, TLS và endpoint của từng lượt.

### Đối chứng heartbeat hợp lệ

Dịch vụ heartbeat dùng trong phép thử trả phản hồi xác nhận cố định, nên chính các phiên gửi đều cung cấp một ví dụ lưu lượng hợp lệ có tính chu kỳ. Kết quả này minh họa khả năng báo nhầm khi chỉ xét tính định kỳ. Hai PCAP ECHO và các phiên loopback khác môi trường, số mẫu và tầng đo nên không đủ để tính độ chính xác phân loại.

## 6. Phân tích năm tình huống sử dụng

| Tình huống và tác nhân | Điều kiện đạt | Kết quả xác nhận |
| --- | --- | --- |
| UC01 · Trao đổi ECHO
Người vận hành và client | Ghép log hai phía theo phiên, số thứ tự và task ID | 2 phiên Host-only khớp. PCAP xác nhận hướng và nhịp. |
| UC02 · Truyền mẫu
Client chủ động gửi | Đúng cỡ mẫu, hash và chiều byte | 9/9 trên loopback. Chưa có trace Host-only cho file. |
| UC03 · Thay đổi lịch
Người đo cấu hình | Cửa sổ bằng nhau, log gửi monotonic | 12 lượt hợp lệ. CV của lịch biến thiên cao hơn lịch 5 giây. |
| UC04 · Đối chứng
Người phân tích | Áp quy tắc định kỳ lên heartbeat hợp lệ | 9/12 phiên hợp lệ bị gắn cờ khi CV < 5%. |
| UC05 · Gián đoạn
Người đo tắt bật dịch vụ | Có phản hồi trước, thất bại trong và thành công sau gián đoạn | 3/3 kiểm tra đạt trên loopback. Trạng thái tác vụ chưa được thử. |

### UC04 · Kiểm tra giả thuyết về báo nhầm

Dùng cùng 12 phiên loopback có nhãn hợp lệ làm phản ví dụ. Quy tắc minh họa gắn cờ khi ít nhất 5 khoảng liên tiếp quan sát được và CV dưới ngưỡng. Ngưỡng 1% và 5% đều gắn cờ 9/12 phiên. Ngưỡng 15% gắn cờ 12/12 phiên. Tỷ lệ này áp dụng cho các phiên đối chứng đã chọn. Thiếu tập dương có nhãn và điều kiện tương đương để đo recall hoặc suy rộng tỷ lệ báo nhầm.

### UC05 · Phản hồi sau khi bật lại HTTPS

| Lượt | Tắt dịch vụ | Lượt lỗi trọn trong cửa sổ tắt | Phản hồi đầu sau bật |
| --- | --- | --- | --- |
| 1 | 2,003 s | 5/5 | 69,6 ms |
| 2 | 2,009 s | 5/5 | 42,4 ms |
| 3 | 2,007 s | 5/5 | 79,2 ms |

Probe dùng kết nối HTTPS mới, nhịp mục tiêu 250 ms và timeout 300 ms. Các lần đo cắt qua mốc bật lại được giữ trong log và bỏ khỏi cột lỗi trong cửa sổ tắt. Số ms phụ thuộc lịch probe, TLS và xử lý cục bộ. Kết quả chưa đo được tiếp tục tác vụ hoặc loại trùng sau khởi động.

## 7. Đề xuất giải pháp và cách đánh giá

### Sàng lọc theo dữ liệu mạng

Nhóm các kết nối theo nguồn, dịch vụ đích và cửa sổ thời gian. Tính khoảng lặp, độ biến thiên và tỷ lệ byte hai chiều. Tính định kỳ có thể dùng để ưu tiên xem xét nếu đi kèm đích ít gặp, lưu lượng lệch khỏi mức nền và tiến trình nguồn bất thường. Log endpoint hoặc dữ liệu DNS/proxy giúp kiểm tra vì sao kết nối xuất hiện.

| Giai đoạn | Thiết kế đề xuất | Quyết định |
| --- | --- | --- |
| Thu nhận | Dùng flow từ Zeek conn.log [9] và log tiến trình/kết nối từ Sysmon [10] khi có. Với một flow dài, dùng mốc cụm hoạt động từ dữ liệu gói. | Kiểm tra đủ thời điểm, địa chỉ, chiều và tiến trình. |
| Sàng lọc | Phân nhóm host và dịch vụ đích. Tính chu kỳ, CV, số byte hai chiều và độ mới của đích theo đường cơ sở từng nhóm máy. | Đưa vào hàng cần xem xét khi nhiều tín hiệu đồng thời bất thường. |
| Xác minh | Đối chiếu ứng dụng đã đăng ký, đích được phép, lịch bảo trì và tiến trình nguồn. Trường hợp thiếu telemetry giữ trạng thái chưa xác minh. | Chỉ chuyển mức rủi ro khi có bằng chứng bổ sung. |
| Đo hiệu quả | So quy tắc chu kỳ với quy tắc đa tín hiệu trên tập có nhãn độc lập, chia theo máy/đích/thời gian trước khi chỉnh ngưỡng. | Báo precision, recall, cảnh báo trên mỗi máy/ngày và thời gian điều tra. |

### Hạn chế theo ngữ cảnh

Giới hạn kết nối ra theo nhu cầu ứng dụng và chính sách tổ chức. Giám sát các thay đổi đích, lưu lượng và tiến trình. Điều tra cảnh báo trước khi chặn vì heartbeat giám sát, đồng bộ hoặc cập nhật có thể tạo chu kỳ tương tự. Đề xuất ở mức khái niệm, chưa đo tỷ lệ báo nhầm trên dữ liệu độc lập.

### Phạm vi đã kiểm chứng

Mục 10 và 11 trình bày dữ liệu chính từ 24 khối Host-only. Các thử nghiệm loopback ở mục trước dùng làm bằng chứng kiểm tra ban đầu. Phiên ECHO dùng PCAP và log lịch sử. Phạm vi gồm HTTPS trên một máy vật lý và hai ngày thu. Hiệu quả đối với C2 thực tế hoặc các giao thức khác chưa được đo.

Kết quả đối chứng giúp loại cách diễn giải chỉ dựa vào chu kỳ. Hiệu quả của giải pháp đa tín hiệu là giả thuyết nghiên cứu tiếp theo. Bộ hiện tại chưa có tiến trình nguồn, lịch sử đích hoặc tập dương phù hợp để kiểm định trực tiếp.

## 8. Đối chiếu phương án sáu bước

| Bước | Bằng chứng đã có | Giới hạn |
| --- | --- | --- |
| 1. Môi trường | 24 khối HTTPS Windows–Ubuntu có PCAP và log hai đầu | Một máy vật lý và hai ngày thu. |
| 2. Chức năng | Đăng ký, hàng đợi ECHO và kết quả qua log hai phía. Truyền mẫu có hash. | File mẫu tách khỏi vòng giao tác vụ. |
| 3. Vận hành | Log monotonic, interval/jitter, xác minh TLS và probe gián đoạn cục bộ. | Chưa chứng minh xác thực agent hoặc phát lại tác vụ an toàn qua khởi động lại. |
| 4. Thực nghiệm | 24 khối Host-only và hai phiên ECHO lưu trước đó. | Ca gián đoạn đo mã trạng thái tầng HTTP. |
| 5. Phân tích | Timeline log, thống kê frame và flow, CV, byte theo chiều, đối chứng, kết luận. | Chưa đo hiệu quả quy tắc đa tín hiệu trên tập độc lập. |
| 6. Bàn giao | PDF, slide, chương trình đo, CSV, PCAP, sơ đồ và hướng dẫn tái lập. | Phạm vi chứng minh được ghi trong từng mục. |

### Tài liệu tham khảo

1. [MITRE ATT&CK T1071](https://attack.mitre.org/techniques/T1071/)
2. [MITRE ATT&CK T1071.001](https://attack.mitre.org/techniques/T1071/001/)
3. [MITRE ATT&CK T1071.004](https://attack.mitre.org/techniques/T1071/004/)
4. [MITRE ATT&CK T1095](https://attack.mitre.org/techniques/T1095/)
5. [Python ssl](https://docs.python.org/3/library/ssl.html)
6. [Wireshark TLS](https://wiki.wireshark.org/TLS)
7. [Oracle VirtualBox Virtual Networking](https://docs.oracle.com/en/virtualization/virtualbox/7.2/user/networkingdetails.html)
8. [Python monotonic clock](https://docs.python.org/3/library/time.html#time.monotonic)
9. [Zeek conn.log](https://docs.zeek.org/en/current/reference/logs/conn.html)
10. [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
## 9. Sản phẩm và demo Windows–Ubuntu

Sản phẩm demo có client Ubuntu và dịch vụ Windows. Client chủ động gửi heartbeat theo lịch và gửi ba mẫu sinh sẵn. Dịch vụ trả xác nhận hoặc hash của mẫu. Bộ kiểm chứng ghép JSONL hai phía theo cổng nguồn, kích thước, mã HTTP và SHA-256. Luồng ECHO dùng log và PCAP Host-only lịch sử.

| Lịch | Thời lượng | Số lượt | Khoảng gửi TB | Cổng nguồn |
| --- | --- | --- | --- | --- |
| fixed05 | 30 s | 6 | 5,000 s | 51036 |
| fixed10 | 30 s | 3 | 10,010 s | 51038 |
| jitter | 30 s | 7 | 4,814 s | 51040 |

Tất cả 3 mẫu trong lượt demo đều khớp SHA-256. Capture enp0s3 có 706 frame TCP 8443 và 4 flow khớp cổng nguồn trong log. Đây là kiểm chứng demo tích hợp một lần. Ma trận ba lượt lặp ở mục 4–5 vẫn lấy từ phép thử loopback đã kiểm soát.

Trong lượt minh họa gián đoạn ở tầng HTTP, Ubuntu nhận 5 phản hồi 503 trên tổng số 94 lượt probe. Hai log khớp chuỗi trạng thái và ghi nhận 200 trở lại. Phương pháp này mô phỏng API tạm thời không khả dụng trong một khoảng đã định trước.

Bằng chứng nằm trong du_lieu/hostonly-final. Xem nhanh Xem_demo_san_pham.html. Chế độ dự phòng chạy hai tiến trình cục bộ và tạo cùng dạng log, ghi rõ nguồn là Windows loopback.

## 10. Thực nghiệm 24 khối trên Host-only

Thu 24 khối vào 2 ngày thực tế (2026-12-10, 2026-12-14). Mỗi khối có sáu cửa sổ 240 giây chạy riêng theo thứ tự xáo trước. Các khối giữ kín có thêm một cửa sổ với ba kết nối đồng thời. Log hai đầu và PCAP enp0s3 được đối chiếu theo kết nối. D01B04 được thu lại vì bản đầu thiếu PCAP cho ba điều kiện. Hai nhóm cuối chạy nối tiếp để kịp hạn nộp, với ngày thu thực tế lưu trong sổ đo.

### Khoảng gửi và hoạt động đồng thời

Trung vị chênh lệch IQR giữa jitter và lịch cố định là 0,950 giây trên 24 cặp. IQR là khoảng giữa phân vị 25% và 75% của thời gian giữa hai lần gửi.

Khoảng bootstrap 95% lấy mẫu lại theo khối trong từng ngày đo là [0,852, 1,025] giây.

Khi gộp theo IP đích trong 12 cửa sổ hỗn hợp, 1.367 khoảng liền kề nối hai cụm thuộc hai kết nối khác nhau. Đơn vị phù hợp cho nhịp gửi là từng kết nối TCP.

| Ngày đo | Cặp hoàn chỉnh | Trung vị D trừ A (s) |
| --- | --- | --- |
| 2026-12-10 | 5 | 0,852 |
| 2026-12-14 | 19 | 0,998 |

### Đối chứng và giới hạn nhận diện

| Đối chứng giữ kín | Gắn cờ / đủ điều kiện | Khoảng Wilson 95% |
| --- | --- | --- |
| E · kiểm tra sức khỏe | 12/12 | 75,8% đến 100,0% |
| F · gửi theo đợt | 0/12 | 0,0% đến 24,2% |

Cờ định kỳ dùng CV khoảng gửi dưới 5% trên ít nhất tám khoảng. Ý nghĩa của cờ phụ thuộc vào ngữ cảnh ứng dụng. Bộ đối chứng được tạo trong thí nghiệm trên một máy vật lý.

## 11. Truyền mẫu và gián đoạn HTTPS

| Mẫu | Hash hai phía | Trung vị (ms) | Byte TCP lên / xuống |
| --- | --- | --- | --- |
| 10 KiB | 24/24 | 14,3 | 10.679 / 2.130 |
| 100 KiB | 24/24 | 63,3 | 102.972 / 2.130 |
| 1024 KiB | 24/24 | 556,4 | 1.050.403 / 2.130 |

Thời gian tính từ lúc gửi đến khi đọc hết phản hồi trên Ubuntu. Số byte lấy từ tải TCP quan sát được, gồm chi phí TLS và có thể gồm byte gửi lại.

Đối chứng có 0/720 phản hồi 503. Cửa sổ gián đoạn có 120/720 phản hồi 503. Log hai đầu xác minh 24/24 cặp lượt thăm dò. Phép đo phản ánh tình trạng HTTP trên dịch vụ đang lắng nghe.

Kết quả, biểu đồ và dữ liệu nguồn nằm trong du_lieu/research-results và du_lieu/research-main. Điều kiện chọn khối, thay đổi lịch và các lượt giữ lại được ghi trong Thu_thap_nghien_cuu.md và collection-ledger.jsonl.

## 12. Sơ đồ phân tích và minh chứng PCAP

![Hình 1. Luồng phân tích từ bản bắt gói và log tới bảng kết quả 24 khối.](Minh_chung_24_khoi/So_do_luong_phan_tich.png)

Hình 1. Luồng phân tích từ bản bắt gói và log tới bảng kết quả 24 khối.

![Hình 2. Bảng trích từ frame 19, log Ubuntu và log Windows của khối D03B08. Đây là hình diễn giải dữ liệu nguồn.](Minh_chung_24_khoi/Minh_chung_PCAP_va_log.png)

Hình 2. Bảng trích từ frame 19, log Ubuntu và log Windows của khối D03B08. Đây là hình diễn giải dữ liệu nguồn.

Mở window.pcapng trong thư mục D03B08-083512 và lọc tcp.port == 8443 && tcp.port == 47626. Đối chiếu frame 19 với yêu cầu số 2 trong request_capture_alignment.csv. PCAP quan sát tải TCP, còn mã HTTP và ý nghĩa heartbeat lấy từ log.

## 13. Tình huống demo và nguồn đối chiếu

Mở Demo_minh_chung_24_khoi.html từ thư mục đồ án. Dùng các mục PCAP và log, truyền mẫu, HTTP 503, đối chứng theo thứ tự.

| Mục trình diễn | Bằng chứng chỉ tại chỗ |
| --- | --- |
| Ghép PCAP và log | Frame 19, cổng 47626, dòng gửi tại Ubuntu và dòng nhận tại Windows. |
| Truyền mẫu có kiểm soát | Ba hash ở khối D03B08, thời gian phản hồi từng mẫu và bảng 72 lượt. |
| HTTP 503 | Mở chuỗi mã phản hồi quanh lúc chuyển trạng thái và so với lượt đối chứng. |
| Luồng và đối chứng | Ba cổng nguồn của cửa sổ đồng thời. So quy tắc CV trên đối chứng E và F. |

![Hình 3. Ảnh terminal từ phiên ECHO lịch sử. Task ID và trạng thái được đối chiếu với log đã lưu.](du_lieu/nguon/echo-terminal.png)

Hình 3. Ảnh terminal từ phiên ECHO lịch sử. Task ID và trạng thái được đối chiếu với log đã lưu.

Phần trình diễn D03B08 phát lại bằng chứng đã thu. Chạy HTTPS mới theo Huong_dan_demo.md nếu môi trường trình bày cho phép. ECHO được minh họa bằng ảnh, PCAP và log lịch sử.

## 14. Hướng đề xuất giải pháp phòng thủ

![Hình 4. Kiến trúc đề xuất từ sàng lọc lưu lượng đến xác minh và đánh giá.](Minh_chung_24_khoi/So_do_giai_phap_phong_thu.png)

Hình 4. Kiến trúc đề xuất từ sàng lọc lưu lượng đến xác minh và đánh giá.

Sàng lọc theo từng kết nối TCP bằng CV, đích đến và số byte theo chiều. Đối chiếu ngữ cảnh tiến trình, danh mục dịch vụ được phép và lịch bảo trì. Các phiên thiếu ngữ cảnh hoặc có nhiều tín hiệu bất thường được ưu tiên kiểm tra.

Thử nghiệm cho thấy quy tắc CV dưới 5% gắn cờ 12/12 phiên kiểm tra sức khỏe hợp lệ. Đây là cơ sở để bổ sung ngữ cảnh. Để đánh giá cải tiến, dùng tập độc lập gồm phiên hợp lệ và phiên đã được xác minh cần cảnh báo, chia theo máy và ngày để tránh trùng giữa huấn luyện và kiểm định. So hai quy tắc bằng precision, recall và số cảnh báo trên mỗi máy/ngày.

## 15. Phân tích chiều truyền và nhiều đích

Bảng direction_300.csv ghi 300 kết nối đã đối chiếu từ 24 khối. Số luồng gồm 144 phiên riêng, 36 phiên đồng thời, 72 lượt truyền mẫu và 48 lượt thăm dò. 144 mã SHA-256 đầu vào đã được kiểm tra lại.

| Nhóm | Số lượt | Trung vị tỷ trọng gửi |
| --- | --- | --- |
| A, E, F chạy riêng | 24 mỗi nhóm | 52,11% mỗi nhóm |
| Truyền 10 KiB | 24 | 83,37% |
| Truyền 100 KiB | 24 | 97,97% |
| Truyền 1 MiB | 24 | 99,80% |

Tỷ trọng là byte tải TCP Ubuntu gửi chia tổng tải TCP hai chiều, tính trước theo từng luồng. Tải TCP chứa dữ liệu TLS và có thể tính byte truyền lại. Ba nhóm A, E và F có cùng tỷ trọng gửi điển hình dù nhịp và mục đích khác nhau.

Bản ghi công khai smallFlows có 391 lượt mở TCP IPv4, 87 IP đích và 112 dịch vụ IP và cổng, trong 10 cửa sổ 30 giây có lượt mở. Trong cửa sổ đầu, 79 lượt mở đến 33 IP. Đích đứng đầu chiếm 20,25% lượt mở. Trong cửa sổ thứ hai, 10 trong 13 IP đã xuất hiện trước đó.

Dữ liệu Tcpreplay là mẫu kiểm tra phương pháp với nhiều đích. Tỷ trọng theo số lượt mở độc lập với tỷ trọng byte. Bản ghi thiếu nhãn sự cố và có thời lượng ngắn. Nguồn và SHA-256 nằm trong du_lieu/da-dich/NGUON.md.

## 16. Kiểm tra độ nhạy và minh chứng ECHO

Với tiêu chí CV dưới 5% và ít nhất 8 khoảng giữa các cụm, E bị gắn cờ 12/12 và F 0/12 ở cả ba ngưỡng gom cụm 20, 50 và 100 ms. Đổi ngưỡng không xử lý được cảnh báo nhầm ở E. Bảng defense_thresholds.csv cho phép kiểm tra từng luồng.

Ưu tiên đối chiếu danh mục ứng dụng, đích và tiến trình. Khi chưa có lịch sử hoặc kết quả thay đổi theo ngưỡng, giữ trạng thái chưa đủ bằng chứng. Đánh giá kết hợp nhiều tín hiệu cần dữ liệu độc lập có nhãn.

![H02. Ảnh terminal Ubuntu gốc từ phiên CHECK-CLOSE đã lưu.](du_lieu/nguon/echo-terminal.png)

H02. Ảnh terminal Ubuntu gốc từ phiên CHECK-CLOSE đã lưu.

Trong demo, mở Demo_ECHO_direction.html, chọn close-check và bấm Tiếp để theo dõi TASK-001. Mở PCAP cùng phiên hoặc log gốc từ trang bằng chứng. Thứ tự các bước dựa trên quan hệ yêu cầu và phản hồi. Không tính độ trễ một chiều bằng hai đồng hồ khác nhau.

## 17. Phụ lục ảnh phân tích nhiều đích

![H10. Ảnh chụp giao diện phân tích bản ghi smallFlows. Đối chiếu với CSV và SHA-256 trong manifest.](Minh_chung_goc/originals/H10-da-dich.png)

H10. Ảnh chụp giao diện phân tích bản ghi smallFlows. Đối chiếu với CSV và SHA-256 trong manifest.

## 18. Kiểm định ngoại tuyến trên CTU-13

Tệp NetFlow hai chiều của kịch bản 11 là dữ liệu độc lập với NT140. Giai đoạn 40% đầu theo thời lượng cung cấp lịch sử IP:cổng đích. Phần còn lại chấm 6 luồng From-Botnet và 148 luồng From-Normal. Có 10.037 luồng TCP còn lại không tham gia tính điểm do nhãn ngoài phạm vi.

| Quy tắc | TP | FP | FN | TN | Precision | Recall |
| --- | --- | --- | --- | --- | --- | --- |
| Đích hiếm | 3 | 33 | 3 | 115 | 8,3% | 50,0% |
| Byte nguồn ≥ 80% | 0 | 0 | 6 | 148 | — | 0,0% |
| Hai điều kiện cùng đúng | 0 | 0 | 6 | 148 | — | 0,0% |

Đích hiếm phát hiện 3/6 nhưng báo nhầm 33/148, tương đương 22,3%. Khi yêu cầu thêm tỷ trọng byte nguồn từ 80%, số báo nhầm về 0 và đồng thời bỏ sót toàn bộ 6 luồng. Precision của quy tắc không sinh cảnh báo không xác định. Kết quả ủng hộ dùng hai dấu hiệu như dữ kiện điều tra, chưa đủ để làm điều kiện chặn.

Đây là phép thử về đích và chiều truyền trên một kịch bản năm 2011. Nhãn nguồn Botnet không đồng nghĩa mọi luồng trong nhóm là C2. NetFlow tổng hợp còn thiếu nhịp yêu cầu bên trong kết nối và dữ liệu tiến trình. Chưa có đánh giá độc lập đầy đủ cho phương án kết hợp cả ba nhóm tín hiệu.

![H13. Ảnh chụp trình duyệt hiển thị đầu ra từ tệp đánh giá CTU-13.](Minh_chung_goc/originals/H13-audit.png)

H13. Ảnh chụp trình duyệt hiển thị đầu ra từ tệp đánh giá CTU-13.

Nguồn, SHA-256 và cách chạy lại có trong du_lieu/ctu13/NGUON.md. Bảng đánh giá gốc là du_lieu/ctu13/evaluation.json.


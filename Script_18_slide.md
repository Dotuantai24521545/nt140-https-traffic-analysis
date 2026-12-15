# NT140 · Kịch bản bảo vệ đồ án
Đỗ Tuấn Tài · 24521545 · Đề tài 07 · 18 slide và demo

Đọc thành tiếng đoạn “Lời nói”. Các dòng “Chỉ”, “Hiểu” và “Thao tác” để tập riêng. Dự trù 10–12 phút nói và 4–5 phút demo. Nếu chỉ có 10 phút, rút slide 3–8 còn một câu mỗi trang, dành 3 phút cho demo đã lưu.

## 01 · Nghiên cứu giao tiếp Command-and-Control
Lời nói — Em chào thầy cô và các bạn. Em là Đỗ Tuấn Tài, mã số sinh viên 24521545. Em xin trình bày đề tài số 07, nghiên cứu giao tiếp Command-and-Control, gọi tắt là C2. Em bắt đầu từ một tình huống khá quen thuộc. Nếu một máy cứ năm giây liên lạc với cùng một máy chủ qua HTTPS, liệu người giám sát mạng có đủ căn cứ để báo động không? Em sẽ dùng dữ liệu hai đầu kết nối để kiểm tra nhận định đó.

Hiểu — Đọc C2 là “xi tu”. PCAP là tệp ghi gói mạng. Mở đầu bằng câu hỏi để cuối buổi quay lại trả lời. Không cần đọc tên tệp hay đọc địa chỉ IP ngay.

## 02 · Câu hỏi nghiên cứu
Lời nói — Khi HTTPS mã hóa nội dung, em vẫn thấy thời điểm, chiều đi, địa chỉ và độ dài gói. Em đặt ba câu hỏi. Thứ nhất, khi đổi nhịp gửi, em có quan sát được sự khác biệt không? Thứ hai, nếu chỉ tăng lượng dữ liệu gửi đi thì chiều về có tăng tương ứng không? Thứ ba, một dịch vụ hợp lệ báo trạng thái đều đặn có bị quy tắc phát hiện gắn cờ không? Câu thứ ba giúp em đánh giá giới hạn của hai quan sát đầu.

Chỉ — Lần lượt chỉ ba mục. Nhấn vào “hợp lệ”. Ví dụ một ứng dụng giám sát cứ 5 giây báo rằng dịch vụ còn hoạt động. Đó là heartbeat. Beacon ở đây mô tả liên lạc lặp lại theo lịch.

## 03 · C2 trong bối cảnh an toàn mạng
Lời nói — Trong một sự cố thực, C2 là kênh trao đổi giữa bên điều khiển và thiết bị đã bị xâm nhập. Để hiểu kênh này em tách ba vấn đề. Ai liên lạc với ai là kiến trúc. Bên nào chủ động hỏi và phản hồi khi nào là cơ chế. Dữ liệu đi qua HTTPS hay DNS là lựa chọn giao thức. Em khảo sát nhiều kênh ở phần lý thuyết và chọn HTTPS để đo sâu vì có thể kiểm tra mình suy luận được gì khi nội dung bị mã hóa.

Hiểu — Tập trung có đầu mối chung, ngang hàng có trao đổi giữa các nút. Polling nghĩa là phía máy khách định kỳ hỏi. Một kết nối mở lâu vẫn có thể chứa nhiều lần hỏi. MITRE ATT&CK T1071 là nhóm giao tiếp dùng giao thức ứng dụng, .001 là giao thức web, .004 là DNS. Các mã này dùng phân loại hành vi. Trong đồ án, Ubuntu chạy chương trình thử nghiệm có kiểm soát. Không có bước lây nhiễm.

## 04 · Topology và kiến trúc đo
Lời nói — Mời thầy cô nhìn từ Ubuntu sang Windows. Máy ảo Ubuntu có địa chỉ đuôi 10, chủ động kết nối đến dịch vụ HTTPS trên Windows đuôi 1, cổng 8443. Hai bên ở cùng một máy vật lý, nối qua mạng ảo Host-only. Em ghi gói tại card enp0s3 của Ubuntu và lưu nhật ký ở cả hai đầu. Phần bên phải là phép thử ban đầu trên một hệ điều hành để kiểm tra cách đo. Kết quả 24 khối lấy từ mô hình bên trái.

Chỉ — Đọc đầy đủ một lần “192.168.45.10 đến 192.168.45.1, cổng 8443”. Địa chỉ cho biết máy, cổng cho biết dịch vụ. 127.0.0.1 là địa chỉ tự liên lạc trong cùng hệ điều hành. Host-only vẫn cho VM liên lạc với Windows. Không khẳng định cô lập tuyệt đối.

Hiểu — TLS 1.3 bảo vệ dữ liệu trao đổi. Xác minh chứng chỉ máy chủ và địa chỉ trong chứng chỉ khác với xác thực danh tính máy khách. Đồng hồ monotonic dùng đo thời lượng trên cùng máy, tránh lấy giờ của hai máy trừ trực tiếp.

## 05 · Trình tự và phương pháp đo
Lời nói — Em gọi một vòng đo đủ các điều kiện là một khối. Trong mỗi khối, em xáo thứ tự sáu điều kiện để một cấu hình không luôn chạy đầu hoặc cuối. Mỗi điều kiện có kết nối riêng trong 240 giây, tức bốn phút. Em so hai điều kiện trong cùng khối để giảm ảnh hưởng của môi trường thay đổi giữa các lần chạy. Có 5 khối ngày 10 tháng 12 và 19 khối ngày 14 tháng 12 năm 2026. Em giữ cách chia theo ngày khi ước lượng độ bất định.

Hiểu — A, B, C lần lượt gửi cố định 5, 10, 20 giây. D thay đổi trong khoảng 4–6 giây. E là kiểm tra sức khỏe đều. F gửi theo đợt. E và F đều hợp lệ. Nhóm giữ kín dành cho đánh giá riêng, tránh chọn ngưỡng dựa trên chính kết quả cần đánh giá.

Chỉ — 24 × 6 = 144 kết nối chạy riêng. Trong 12 khối giữ kín có thêm 12 cửa sổ, mỗi cửa sổ chạy A, E, F đồng thời. Thêm 12 × 3 = 36 kết nối, tổng 180 kết nối cho phần nhịp gửi. Ba luồng đồng thời dùng chung bốn phút. 144 × 4 + 12 × 4 = 624 phút cửa sổ đo nhịp, tức 10 giờ 24 phút, chưa tính phần khác. Không gọi đây là 24 ngày hay 180 máy.

## 06 · Đối chiếu phương án triển khai
Lời nói — Bảng này giúp kiểm tra lời hứa ban đầu của đồ án. Em đã có môi trường hai hệ điều hành, dữ liệu truyền mẫu, log, bản ghi gói và phép đối chứng. Có ba giới hạn em muốn nêu rõ. ECHO là phiên lưu trước đây. Phép truyền mẫu chạy riêng. Khi kiểm tra gián đoạn, em đo dịch vụ trả lời gì, chưa kiểm tra việc khôi phục tác vụ. Vì vậy từng kết luận dưới đây sẽ gắn với đúng phép đo.

Chỉ — Chỉ ngang từ hàng chức năng sang cột còn thiếu. Nhắc thêm việc xác thực agent, lưu trạng thái tác vụ và đánh giá trên tập độc lập chưa được kiểm chứng trọn vẹn. 24/24 chỉ xác nhận số khối nghiên cứu đạt tiêu chí.

## 07 · Năm tình huống sử dụng
Lời nói — Em dùng năm tình huống vì mỗi tình huống cần một loại bằng chứng riêng. Với UC01, em tìm cùng mã tác vụ và kết quả ở hai đầu của hai phiên lưu. UC02 kiểm tra dữ liệu có khớp qua mã băm. UC03 đo khoảng thời gian giữa các lần gửi. UC04 thử xem quy tắc có báo nhầm dịch vụ lành tính. UC05 so sánh phản hồi khi dịch vụ bình thường và khi dịch vụ tạm trả lỗi. Em sẽ đi sâu vào cách đọc từng kết quả ở các slide sau.

Hiểu — Đơn vị đếm lần lượt là phiên, lượt truyền, khối ghép cặp, phiên đối chứng và lượt thăm dò. Không cộng năm hàng để ra một tỷ lệ thành công chung. 72 = 3 cỡ × 24 khối. 720 = 30 lượt × 24 khối cho mỗi chế độ.

## 08 · Đề xuất phát hiện theo nhiều tín hiệu
Lời nói — Giả sử hệ thống thấy một kết nối rất đều. Câu hỏi tiếp theo của người trực an toàn mạng sẽ là ứng dụng nào tạo kết nối và đích này có phù hợp với nhiệm vụ của ứng dụng không. Vì vậy em đề xuất kết hợp dấu vết mạng với nhật ký tiến trình. Ở phần kết quả em sẽ cho thấy vì sao cần bước kiểm tra này.

Hiểu — Zeek conn.log là nguồn tóm tắt kết nối có thể dùng khi triển khai. Một dòng tổng hợp cả kết nối dài có thể che mất nhịp bên trong nên cần xem thêm cụm gói theo thời gian. Dữ liệu chính của đồ án là PCAP và log ứng dụng. Slide 8 đặt giả thuyết, slide 17 giải thích quyết định và cách kiểm định.

## 09 · Bằng chứng demo ECHO đã lưu
Lời nói — Bên trái là những gì em quan sát được trên mạng. Phiên close-check có một kết nối TCP với 76 khung hình mạng phù hợp bộ lọc. Bên phải là nhật ký ứng dụng. Sau đăng ký, lần liên lạc thứ ba nhận mã TASK-001. ECHO ở đây nghĩa là gửi lại đúng chuỗi CHECK-CLOSE đã nhận. Nhật ký trả kết quả ghi completed. Nhờ cùng mã tác vụ em nối được yêu cầu và kết quả.

Chỉ — Khung nhỏ nhất 66 byte, lớn nhất 1.442 byte. Tổng theo chiều Ubuntu gửi đến Windows là 5.087 byte, chiều ngược lại 5.938 byte. Có bắt tay, xác nhận TCP và dữ liệu nên 76 frame không tương ứng 76 lần hỏi. Một flow là một luồng kết nối giữa hai đầu. ECHO trong ứng dụng chỉ phản hồi văn bản, khác với ping.

Hiểu — Dùng đúng tệp demo-https-close-check.pcapng. Nếu thấy 80 gói tổng và 76 sau lọc, hai số đang đếm hai phạm vi. Hai cờ FIN và không có RST trong phiên này. Chữ CHECK-CLOSE đọc từ log.

## 10 · Ảnh hưởng của lịch gửi
Lời nói — Em xin so hàng đầu và hàng cuối. Cả hai đều có khoảng gửi điển hình gần năm giây. Nếu chỉ nhìn trung vị, ta rất dễ tưởng chúng giống nhau. Nhưng với lịch cố định, độ rộng của nửa giữa dữ liệu chỉ khoảng hai mili giây. Với lịch thay đổi từ bốn đến sáu giây, độ rộng này gần một giây. Như vậy sự khác nhau nằm ở độ phân tán. Khi ghép cặp từng khối, mức tăng điển hình là 0,950 giây.

Chỉ — Đọc bảng theo hàng. Trong 240 giây, lịch 5 giây có 48 lượt, 10 giây có 24, 20 giây có 12. Lần đầu ở gần giây 0, không tính thêm lần ở giây 240. 48 lần gửi tạo 47 khoảng kế tiếp. Lịch D có 47–50 lượt do mỗi khoảng thay đổi. Trung vị nhịp tương ứng 5,000 / 10,000 / 20,000 / 5,003 giây.

Hiểu — Trung vị là giá trị ở giữa sau khi sắp xếp. CV = độ lệch chuẩn chia trung bình rồi nhân 100%. Ví dụ trung bình 5 giây, độ lệch chuẩn 0,25 giây thì CV bằng 5%. Ba lịch đều có CV rất nhỏ, lần lượt 0,059%, 0,036%, 0,025%. Lịch D đạt 11,636%. CV đo độ phân tán tương đối, không phải tỷ lệ mất gói.

Hiểu — IQR = phân vị 75% trừ phân vị 25%. Ví dụ minh họa 5,5 trừ 4,5 bằng 1 giây. IQR thực đo A/B/C/D là 0,002 / 0,003 / 0,004 / 0,954 giây, tương ứng 2 / 3 / 4 / 954 mili giây. CV có thể giảm khi IQR tăng vì CV chia cho trung bình và dùng độ lệch chuẩn.

Nếu bị hỏi — Vì sao 0,954 trừ 0,002 ra 0,952 mà slide ghi 0,950? Em tính D trừ A riêng trong từng khối, sau đó lấy trung vị của 24 hiệu. Trừ hai trung vị của hai cột là phép tính khác. Bootstrap lấy mẫu lại có hoàn lại các khối trong từng ngày, giữ 5 và 19 khối mỗi lần rồi tính lại thống kê. Khoảng tin cậy 95% từ 0,852 đến 1,025 giây mô tả độ bất định của mức tăng điển hình. Khoảng này không chứa 0. Không diễn giải rằng 95% gói có độ trễ trong khoảng ấy.

## 11 · Ảnh hưởng của kích thước mẫu
Lời nói — Em tăng mẫu từ 10 KiB lên 100 KiB rồi 1 MiB. Mỗi cỡ được đo 24 lượt. Mã băm khớp ở cả 72 lượt. Lượng byte gửi tăng theo mẫu trong khi trung vị chiều về giữ ở 2.130 byte vì phản hồi chỉ cần xác nhận ngắn. Thời gian từ lúc gửi đến lúc Ubuntu đọc xong phản hồi tăng từ 14,3 lên 63,3 rồi 556,4 mili giây.

Chỉ — Một KiB bằng 1.024 byte. Ba mẫu gốc dài 10.240, 102.400 và 1.048.576 byte. Tải TCP gửi tương ứng 10.679, 102.972 và 1.050.403 byte. Với mẫu nhỏ, chênh 439 byte. Tải TCP còn mang thông tin HTTP và TLS, có thể bao gồm truyền lại. Không gán toàn bộ phần chênh cho mã hóa.

Hiểu — SHA-256 cho chuỗi băm dài 256 bit, thường hiện thành 64 ký tự hệ 16. So cả chuỗi để kiểm tra dữ liệu. Thời gian còn gồm xử lý, truyền và đọc phản hồi. Không dùng số này làm thời gian một chiều hay tốc độ tối đa của mạng. 72/72 chỉ áp dụng ba mẫu đã đo.

## 12 · Đối chứng và gián đoạn HTTPS
Lời nói — Đây là kết quả em muốn nhấn mạnh nhất. Em thử quy tắc đơn giản, gắn cờ nếu CV nhỏ hơn 5%. Cả 12 phiên kiểm tra sức khỏe hợp lệ đều bị đánh dấu, trong khi không phiên nào trong 12 phiên gửi theo đợt bị đánh dấu. Quy tắc nhận ra tính đều, nhưng tính đều tự nó chưa nói lên mục đích của kết nối.

Lời nói — Trong phép gián đoạn, mỗi bên có 720 lượt thăm dò. Bên bình thường không có mã 503. Bên được cấu hình tạm ngừng phục vụ có 120 phản hồi 503, tức khoảng 16,7%. Cuối cùng, khi trộn các kết nối cùng đích, em tạo ra 1.367 khoảng thời gian nối nhầm hai luồng. Vì vậy em tách kết nối trước khi đo nhịp.

Hiểu — HTTP 503 nghĩa là dịch vụ báo tạm thời không sẵn sàng. Máy vẫn nhận được phản hồi HTTP. Không gọi 120 lượt này là mất gói. Ví dụ A gửi giây 0 và 5, E gửi giây 2 và 7. Gộp thành 0, 2, 5, 7 sẽ thấy khoảng 2, 3, 2 dù từng luồng đều 5 giây. 1.367 là số cặp liền kề khác luồng trong 12 cửa sổ, không phải số kết nối.

Nếu bị hỏi — 12/12 là 100% trên nhóm E đã chọn. Khoảng Wilson 95% của tỷ lệ gắn cờ E khoảng 75,8–100%, F khoảng 0–24,2%. Với 12 phiên mỗi nhóm còn nhiều bất định. Không suy ra tỷ lệ phát hiện C2 ngoài thực tế.

## 13 · Trình diễn sản phẩm Windows–Ubuntu
Lời nói — Để thầy cô xem ngay trong lớp, em có bản trình diễn ngắn 30 giây. Ba lịch chạy song song trên ba kết nối. Lần ghi mẫu có 6 lượt ở lịch 5 giây, 3 lượt ở lịch 10 giây và 7 lượt ở lịch thay đổi. Sau đó ba mẫu đi chung một kết nối thứ tư. Tổng cộng Wireshark ghi được 706 frame TCP cổng 8443 trong lần lưu này. Em sẽ mở sản phẩm ở cuối bài để đối chiếu.

Hiểu — 6 + 3 + 7 = 16 heartbeat. 706 còn bao gồm truyền mẫu, bắt tay, phản hồi và xác nhận. Số frame thay đổi giữa các lần chạy. Cửa sổ ngắn để trình diễn chức năng, bảng slide 10 lấy từ cửa sổ 240 giây. Nếu đã trình diễn ở đây thì bỏ bước chạy lại ở slide 18.

## 14 · Ảnh demo từ phiên Host-only
Lời nói — Đây là ảnh terminal thật của phiên CHECK-CLOSE đã lưu. Mời thầy cô nhìn vào ba trường. Số thứ tự 3 cho biết lần liên lạc thứ mấy. TASK-001 là mã ghép tác vụ với kết quả. Cuối cùng, completed cho thấy ứng dụng đã xác nhận kết quả. Phần tiếp theo em chuyển sang một bản ghi khác để giải thích cách kiểm tra độc lập bằng gói mạng.

Chỉ — Rê chuột từ seq đến task_id rồi đến result. Không đọc mọi dòng JSON. Nếu ảnh nhỏ, mở Bang_chung_demo.html và phóng to bằng Ctrl và dấu cộng. Slide 9 giải thích ý nghĩa, slide 14 chỉ dùng để chỉ bằng chứng.

## 15 · Đối chiếu PCAP và log
Lời nói — Em chọn một yêu cầu cụ thể trong khối D03B08. Khung số 19 đi từ cổng 47626 trên Ubuntu sang 8443 trên Windows. Dựa vào kết nối và mốc giờ, em ghép được với lần gửi số 2. Log hai đầu cùng ghi 200. Sự kiện gửi và lúc ghi nhận gói cách nhau khoảng 0,330 mili giây. Đây là độ lệch giữa hai mốc quan sát, còn ứng dụng mất khoảng 5,734 mili giây để nhận xong phản hồi.

Hiểu — Frame 19 là thứ tự trong tệp, seq 2 là thứ tự yêu cầu trong ứng dụng. 188 byte toàn frame gồm 122 byte tải TCP và 66 byte còn lại. 64 byte là thân yêu cầu do log ghi. Không thể suy ra nội dung chỉ từ 122 byte. D03B08 là mã khối theo lịch, ngày thu thực tế tra sổ thu.

## 16 · Sơ đồ phân tích
Lời nói — Em đi theo sơ đồ từ dữ liệu thô đến kết luận. Đầu tiên tách đúng hai đầu kết nối và chiều đi. Tiếp theo gom những gói mang dữ liệu đi gần nhau thành cụm, vì một yêu cầu có thể tạo nhiều gói. Em tính nhịp trên từng luồng, sau đó mới đối chiếu với log để biết cụm ấy ứng với hoạt động nào. Cuối cùng em ghép cặp cùng khối để so sánh và dùng lưu lượng hợp lệ để kiểm tra báo nhầm.

Hiểu — Với PCAP, chỉ xét chiều gửi mang tải TCP, dùng ngưỡng gom cụm chính 50 ms và kiểm tra thêm 20, 100 ms. Bỏ cụm đầu vì có thể lẫn bắt tay TLS. Nếu có 48 lượt và còn 47 cụm thì 47 cụm cho 46 khoảng. Trong log đủ 48 mốc gửi có 47 khoảng. Đừng nhầm hai cách đếm. Ghép theo cổng chỉ có ý nghĩa trong đúng tệp, đúng cặp địa chỉ và đúng khoảng thời gian vì cổng có thể được dùng lại.

## 17 · Hướng đề xuất giải pháp
Lời nói — Quay lại tình huống đầu bài. Hai máy đều liên lạc năm giây một lần. Một bên do phần mềm giám sát đã đăng ký gửi đến dịch vụ quen thuộc. Bên kia chưa rõ tiến trình và đích hiếm gặp. Em sẽ ưu tiên điều tra bên thứ hai, đồng thời lưu bằng chứng của cả hai. Nếu chỉ dựa vào chu kỳ để chặn, ta có thể làm gián đoạn chính dịch vụ giám sát.

Lời nói — Để kiểm tra giải pháp, em sẽ so hai quy tắc trên cùng một tập độc lập có nhãn. Em muốn biết trong số cảnh báo có bao nhiêu cảnh báo đúng, trong số sự kiện thật phát hiện được bao nhiêu, và mỗi máy một ngày tạo ra bao nhiêu cảnh báo. Đó là ba tiêu chí để quyết định có nên áp dụng.

Hiểu — Precision = cảnh báo đúng chia tổng cảnh báo. Recall = trường hợp thật được tìm thấy chia tổng trường hợp thật. Ví dụ giả định có 10 cảnh báo, 8 đúng, tổng 16 trường hợp thật thì precision 80%, recall 50%. Cảnh báo trên máy/ngày = tổng cảnh báo chia tổng số ngày quan sát cộng trên các máy. Ví dụ này chỉ minh họa công thức. Hai nhóm E, F đều lành tính nên chưa đo được recall với C2 thật.

## 18 · Trình diễn bằng chứng
Lời nói — Em xin trình diễn hai phần. Trước hết là chương trình HTTPS chạy ngắn để xem dữ liệu được tạo ra thế nào. Sau đó em mở lại dữ liệu nghiên cứu đã lưu để thầy cô có thể kiểm tra từ một gói cụ thể đến kết luận của cả 24 khối.

Thao tác — Nhấn Alt+Tab sang PowerShell. Nếu chỉ phát lại, thay câu đầu bằng “Em xin mở phiên đã lưu để thầy cô có thể đối chiếu chính xác các con số trên slide.” Giữ slide 18 để quay lại kết bài.

## Demo 0 · Chuẩn bị trước giờ trình bày
Thao tác — Mở thư mục NT140_CuoiKy. Mở sẵn Demo_minh_chung_24_khoi.html, Xem_demo_san_pham.html và Bang_chung_demo.html bằng trình duyệt. Nhấn vào PCAP và log → Mở hoặc tải PCAP. Mở tệp vừa lấy bằng Wireshark trên máy có cài sẵn. Nếu chỉ Ubuntu có Wireshark, chuẩn bị bản sao đúng PCAP khối D03B08 trong Ubuntu trước buổi học. Không chọn tệp close-check cho frame 19.

Thao tác — Chuẩn bị PowerShell tại NT140, terminal Ubuntu trong VM NT140-C2-Agent, trình duyệt và Wireshark. Tắt thông báo, tăng cỡ chữ, tránh chiếu khóa riêng. Trên Windows, tệp lệnh nằm dưới NT140_CuoiKy. Dùng tên log mới mỗi lần, đổi 01 thành 02 khi tập lại. Chỉ chạy phần trực tiếp khi có sẵn môi trường HTTPS của đồ án. Demo đã lưu mở được khi VM tắt.

## Demo 1 · Chạy sản phẩm HTTPS khoảng 45 giây
Thao tác — Ở Windows, mở thư mục NT140 trong File Explorer, gõ powershell vào thanh địa chỉ rồi Enter. Dán dòng dưới. Đợi dịch vụ sẵn sàng, giữ cửa sổ này mở.
> python NT140_CuoiKy/San_pham_https/https_demo.py server --cert demo_windows_server/certs/server.pem --key demo_windows_server/certs/server-key.pem --log server-bv01.jsonl

Thao tác — Trong Ubuntu nhấn Ctrl+Alt+T. Dán từng dòng bằng Ctrl+Shift+V rồi Enter.
> cd /home/seed/nt140-https-showcase
> python3 https_demo.py client --seconds 30 --ca ca.pem --log client-bv01.jsonl

Lời nói — Trong lúc đợi, em xin giải thích hai cửa sổ. Windows tiếp nhận dữ liệu thử nghiệm. Ubuntu xác minh chứng chỉ máy chủ rồi chạy ba lịch đồng thời. Em giữ thông điệp trạng thái cùng kích thước để so sánh nhịp gửi. Sau 30 giây, chương trình chuyển sang ba mẫu biết trước để kiểm tra toàn vẹn.

Thao tác — Chỉ fixed05, fixed10 và jitter theo tên vì thứ tự in có thể đổi. Đọc số đang hiện. Chỉ ba dòng SHA-256 OK với 10240, 102400, 1048576 byte. Chờ client xong rồi nhấn Ctrl+C tại PowerShell của dịch vụ vừa mở. Nếu có lỗi, chuyển sang Xem_demo_san_pham.html, nói rõ đang dùng lần lưu. Không hứa lần mới có đúng 706 frame.

## Demo 2 · Từ một gói đến log hai đầu khoảng 75 giây
Thao tác — Sang Demo_minh_chung_24_khoi.html → PCAP và log. Trong Wireshark mở bản ghi D03B08 đã chuẩn bị. Dán vào thanh lọc hiển thị rồi Enter.
> tcp.port == 8443 && tcp.port == 47626

Thao tác — Nhấn Ctrl+G, nhập 19 rồi Enter. Kiểm tra cột No. là 19. Mở Transmission Control Protocol ở khung giữa. Chỉ Src Port, Dst Port và Len. Trở lại trình duyệt, bung “Xem dòng log và frame đã chọn”. Tìm request_seq, source_port, peer_port, status.

Lời nói — Toàn khối có 3.834 frame TCP cổng 8443. Em đang thu hẹp vào một kết nối. Gói 19 có 188 byte, trong đó tải TCP là 122 byte. Log Ubuntu ghi gửi yêu cầu thứ hai trên cổng 47626 và phía Windows thấy cùng cổng này. Cả hai ghi 200, nghĩa là yêu cầu thành công. Ý nghĩa ứng dụng đến từ log, còn Wireshark cho em bằng chứng về luồng và thời điểm.

Nếu bị hỏi — Lịch đặt 5,000 giây, thực gửi 5,005979 giây, tức muộn gần 5,979 ms so với lịch. Wireshark hiện khoảng 5,030674 giây tính từ đầu bản ghi. Hai mốc có gốc thời gian khác nhau. Dùng pcap_epoch trừ send_epoch rồi nhân 1.000 được khoảng 0,330 ms. response_ms là 5,734 ms. Ba số đo trả lời ba câu hỏi khác nhau.

## Demo 3 · Kiểm tra mẫu khoảng 35 giây
Thao tác — Bấm Truyền mẫu. Chỉ hàng 1024 KiB, cổng 47646, mã bắt đầu 41758636, cột True và 394,5 ms. Chọn “72 lượt truyền mẫu” nếu cần xem toàn bảng.

Lời nói — Em chỉ đọc vài ký tự đầu để dễ chỉ trên màn hình. Chương trình so sánh toàn bộ mã băm. Trong khối này ba thời gian là 10,4, 35,2 và 394,5 mili giây. Trên slide số cuối là 556,4 vì đó là trung vị 24 lần đo mẫu 1 MiB. Một lượt cụ thể có thể nhanh hơn trung vị.

## Demo 4 · Gián đoạn khoảng 30 giây
Thao tác — Bấm HTTP 503 → Xem các mốc trước, trong và sau cửa sổ gián đoạn. Di chuột từ giây 9 đến giây 15.

Lời nói — Giây 9 trả 200. Từ giây 10 đến hết giây 14 có năm phản hồi 503. Giây 15 lại trả 200. Khối này có 5 trên 30 lượt gặp 503, đối chứng có 0 trên 30. Trên cả 24 cặp, số đếm tương ứng là 120 trên 720 và 0 trên 720. Ta xác nhận được mốc đầu tiên quan sát thấy thành công trở lại theo nhịp thăm dò.

## Demo 5 · Đối chứng và kết bài khoảng 55 giây
Thao tác — Bấm Đối chứng. Chỉ hai dòng E và F, rồi ba cổng của bảng luồng song song. Chọn Giải pháp. Nếu còn thời gian, mở Biểu đồ IQR theo khối, chỉ một cặp A và D trước khi nói kết quả chung.

Lời nói — E và F cùng có 48 lượt. E có CV 0,027%, dưới ngưỡng 5%, nên bị gắn cờ. F có CV 115,953% vì có lúc gửi dồn rồi nghỉ dài. CV có thể vượt 100% khi độ lệch chuẩn lớn hơn trung bình. Ở cửa sổ chạy chung, A dùng cổng 47638, E dùng 47642, F dùng 47640. Nếu chỉ nhìn địa chỉ đích, ta trộn ba lịch này với nhau.

Lời nói — Em xin trả lời câu hỏi mở đầu. Chỉ thấy một máy liên lạc mỗi năm giây thì chưa đủ để kết luận đó là C2. Dữ liệu cho thấy có thể đo tính định kỳ, hướng và kích thước ngay khi nội dung được mã hóa. Nhưng cả 12 phiên kiểm tra sức khỏe hợp lệ đều bị gắn cờ. Vì vậy em đề xuất tách đúng luồng rồi kiểm tra tiến trình và dịch vụ trước khi nâng mức cảnh báo. Em xin cảm ơn thầy cô và sẵn sàng trả lời câu hỏi.

## Phản biện · Khi giảng viên yêu cầu kiểm tra thêm
Nếu bị hỏi — Cho xem ECHO ở đâu? Mở Bang_chung_demo.html, tìm CHECK-CLOSE, chỉ TASK-001 và completed. Mở du_lieu/nguon/demo-https-close-check.pcapng, lọc tcp.port == 8443. Nói rõ đây là phiên lưu ở slide 9 và 14. Cổng 47626 chỉ dùng cho ví dụ D03B08.

Nếu bị hỏi — Vì sao chọn 24 khối? Đây là số vòng đo lặp đã hoàn tất và xác minh trong phạm vi tài nguyên đồ án. Ghép cặp giúp so trong điều kiện gần nhau. Một máy vật lý, hai ngày đo và phân bố 5/19 giới hạn khả năng khái quát. Em chưa chứng minh 24 là cỡ mẫu tối ưu.

Nếu bị hỏi — Có thể chỉ nhìn biểu đồ rồi biết máy nhiễm không? Chưa. E và F giúp kiểm tra dương tính giả. Muốn đánh giá phát hiện thật cần dữ liệu có nhãn cả hai lớp và kiểm định trên máy, ngày hoặc dịch vụ khác.

Nếu bị hỏi — Đóng góp chính là gì? Em xây dựng cách đối chiếu từ bản ghi mạng đến log hai đầu, định lượng thay đổi giữa các lịch gửi và chỉ ra hai nguồn gây hiểu sai là trộn luồng và dịch vụ hợp lệ cũng gửi đều.

Nếu bị hỏi — Nếu chỉ còn một phút? Mở Đối chứng, chỉ E và F cùng 48 lượt nhưng CV khác nhau. Chuyển Giải pháp và nói câu kết. Nếu giảng viên ưu tiên minh chứng thô, thay bằng frame 19 và log 200 hai phía.

## Lời thoại cập nhật cho slide 18

“Mời thầy cô xem phiên close-check. Em bấm Tiếp để lần theo TASK-001 và kết quả CHECK-CLOSE. Sau đó em đối chiếu một gói của khối D03B08 với log hai đầu. Trong 300 luồng NT140, A, E và F có cùng trung vị tỷ trọng gửi 52,11%. Bản ghi công khai smallFlows giúp em kiểm tra cách thống kê khi có nhiều đích, với 87 IP trong 10 cửa sổ. Thử ba ngưỡng gom cụm vẫn gắn cờ 12 phiên E hợp lệ. Điều đó cho thấy em cần kiểm tra thêm loại ứng dụng và ngữ cảnh đích trước khi cảnh báo.”

Thao tác — Mở Demo_ECHO_direction.html → close-check → Tiếp. Sau đó mở Demo_da_dich.html → bảng cửa sổ → kết quả nhóm E và F. Xem ảnh H02, H10, H12 trong Minh_chung_goc khi cần. Phần hash, HTTP 503 và frame 19 vẫn có thể mở trực tiếp từ Demo_minh_chung_24_khoi.html.

## Lời thoại bổ sung về CTU-13

“Trên dữ liệu NetFlow độc lập, quy tắc đích hiếm phát hiện 3 trong 6 luồng Botnet nhưng báo nhầm 33 trong 148 luồng Normal. Khi em thêm điều kiện tỷ trọng byte gửi từ 80%, quy tắc không báo động nữa nhưng bỏ sót cả 6 luồng. Em đề xuất dùng các dấu hiệu này để hỗ trợ điều tra và kiểm tra thêm tiến trình. Tập kiểm định chỉ có một kịch bản, vì vậy em không dùng các tỷ lệ này để dự đoán hiệu quả trên mọi mạng.”

# Minh chứng và nguồn kiểm tra

- H02 là ảnh terminal lịch sử. H10–H12 chụp giao diện phát lại và phân tích.
- H01 là ảnh giao diện đọc cấu hình thực tế từ VBoxManage. Trạng thái poweroff được ghi ở ngày chụp. IP của Ubuntu trong phiên đo đối chiếu được từ PCAP.
- H03–H09 chụp các trang kết quả được tạo bằng cách chạy lại mã kiểm chứng trên PCAP, log và bảng thống kê nguồn. H13 chụp đầu ra của phép đánh giá CTU-13.
- Còn thiếu ảnh mới chụp trực tiếp trong ứng dụng Wireshark và cửa sổ VirtualBox. Ảnh trình duyệt được ghi nhãn theo đúng công cụ chụp.
- Xem manifest.csv để tra ảnh, công cụ tạo kết quả, đường dẫn và SHA-256. Để tái tạo H03–H09, chạy python evidence_terminal.py với mã hình, hoặc chạy python build_audit_views.py để tạo trang đọc lại.

- H14 sử dụng TShark 5.0.0 để đọc ngoại tuyến cả hai PCAP. Ảnh là giao diện trình duyệt chụp ở chế độ nền. Xem [đầu ra gốc](tshark-verified.json) và [trang hiển thị kết quả](H14-tshark.html).

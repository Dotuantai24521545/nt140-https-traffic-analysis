# Kiểm định ngoại tuyến trên CTU-13

Kịch bản 11, NetFlow hai chiều dạng văn bản, bản công khai của Stratosphere Laboratory. Dùng metadata luồng. Để tái lập, tải đúng tệp nguồn vào `du_lieu/ctu13/scenario11.binetflow` rồi chạy `python evaluate_ctu13.py` từ gốc thư mục NT140_CuoiKy.

- [Mô tả tập dữ liệu và cách gán nhãn](https://www.stratosphereips.org/datasets-ctu13)
- [Tệp NetFlow kịch bản 11](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-52/detailed-bidirectional-flow-labels/capture20110818-2.binetflow)
- SHA-256 `cee542d4b5efe4fa1cd59b87ece5aaea9a13d8f0abe56cd07cee31590736428c`

Dùng 40% đầu theo thời lượng để đếm cặp IP đích và cổng. Cặp có tối đa hai lượt ở giai đoạn này được xem là hiếm. Quy tắc chiều truyền đặt ngưỡng byte nguồn từ 80%. Kết hợp bằng phép VÀ. Dùng đúng một lát thời gian còn lại để đánh giá nhãn nguồn From-Botnet và From-Normal. Bỏ qua nhãn Background và các nhãn khác khi chấm. Kết quả chỉ áp dụng cho sáu luồng Botnet và 148 luồng Normal có nhãn đủ điều kiện trong phần đánh giá. Nhãn Botnet chỉ cho biết nguồn luồng theo bộ dữ liệu. NetFlow tổng hợp không mô tả chu kỳ yêu cầu bên trong kết nối TLS.

Nguồn học thuật của bộ dữ liệu: Sebastian Garcia, Martin Grill, Jan Stiborek và Alejandro Zunino, 2014, An empirical comparison of botnet detection methods. [DOI](https://doi.org/10.1016/j.cose.2014.05.011).

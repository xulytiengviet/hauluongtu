# CVNSS4.0-PQC · B27-PQC-128

Prototype nghiên cứu mật mã hậu lượng tử và DNA ký hiệu tiếng Việt. Không dùng cho dữ liệu nhạy cảm trước kiểm toán độc lập.

- Trang: https://xulytiengviet.github.io/hauluongtu/ (sau khi bật Pages).
- FIPS 203 ML-KEM-512, FIPS 204 ML-DSA-44, HKDF-SHA256, AES-256-GCM, SHA3-256.
- Converter 5.0 Audit-Safe độc quyền: người dùng tự đặt vào `vendor/converter.cjs`; không phân phối lại trong kho công khai.
- Node.js >=22, OpenSSL >=3.5. `npm test`, `npm start` (localhost:8787).
- Base27 là mã truyền tải, không tăng entropy. B27-PQC-128 là tên cấu hình, không phải mức bảo mật đã chứng nhận.

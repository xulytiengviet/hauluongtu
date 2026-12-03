# CVNSS4.0-PQC · B27-PQC-128
Prototype nghiên cứu v0.1.1 — DNA ký hiệu tiếng Việt, Base27, tam phân và mật mã hậu lượng tử. Không sử dụng cho dữ liệu nhạy cảm trước kiểm toán độc lập.

[Trang GitHub Pages (sau khi bật)](https://xulytiengviet.github.io/hauluongtu/) · [Đặc tả](docs/spec.md) · [Benchmark lịch sử](docs/benchmark.md)

## Chạy
Node.js >=22, OpenSSL >=3.5. Không cần thư viện npm.
```sh
git clone https://github.com/xulytiengviet/hauluongtu.git
cd hauluongtu
npm test
```
Test primitive chạy với OpenSSL thật. Để chạy nhóm DNA/envelope và Studio, đặt converter 5.0 Audit-Safe hợp lệ vào vendor/converter.cjs, hoặc đặt biến môi trường CVNSS_CONVERTER là đường dẫn tuyệt đối. Converter độc quyền không được công bố trong repo. Không có fallback giả lập.
```sh
npm test
npm start
```
Mở http://127.0.0.1:8787. Khóa tạm, mất khi restart; không dùng dữ liệu thật. Trên Pages chỉ có Base27/trit + báo cáo, không có API OpenSSL.

## Pages
Settings → Pages → Build and deployment → Deploy from a branch → main → / (root) → Save.

## Kiến trúc
FIPS 203 ML-KEM-512, FIPS 204 ML-DSA-44, HKDF-SHA256, AES-256-GCM, SHA3-256. Base27 là mã truyền tải; Ring108/TLWE/GF(27) là hướng nghiên cứu, chưa chứng minh an toàn. Không tuyên bố chứng nhận FIPS 140-3 hay mức bảo mật 128 bit của toàn hệ thống.

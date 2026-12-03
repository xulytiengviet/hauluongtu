# CVNSS4.0-PQC · B27-PQC-128
Đặc tả v0.1.2 / prototype nghiên cứu v0.1.1 — DNA ký hiệu tiếng Việt, Base27, tam phân và mật mã hậu lượng tử. Không sử dụng cho dữ liệu nhạy cảm trước kiểm toán độc lập.

[Trang GitHub Pages (sau khi bật)](https://xulytiengviet.github.io/hauluongtu/) · [Đặc tả](docs/spec.md) · [Benchmark lịch sử](docs/benchmark.md)

## Định danh và chuẩn hóa
B27-PQC-128 là cryptographic suite tích hợp CVNSS4.0 DNA, Base27 và balanced ternary với ML-KEM-512 category 1 và ML-DSA-44 category 2; không phải primitive mới được NIST phê duyệt. Tên 128 không chứng minh mức an toàn toàn hệ thống.

- [Giới thiệu thuật toán, kiến trúc, ưu nhược, áp dụng](docs/algorithm.md)
- [Ma trận NIST và cổng nghiệm thu Stable](docs/nist-compliance.md)
- [Security policy](SECURITY.md)

Không tuyên bố NIST compliant/validated trước khi có bằng chứng phù hợp. Đợt cập nhật này chỉ thay đặc tả và trang giới thiệu, giữ nguyên code mật mã và wire v1.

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

## Cloud Studio v0.1.3
[Triển khai Cloudflare Workers](docs/cloudflare.md) · [Cloud Studio](cloud-studio.html). ML-KEM-512 và ML-DSA-44 thực qua noble, không gọi OpenSSL CLI. `npm install`, `npm run cloud:test`, `npm run cloud:dev` hoặc `npm run cloud:deploy`. Public build thiếu converter → DNA SKIP; private deploy cần converter được cấp quyền. Cloud lab stateless, khác wire v1, chưa chứng nhận/kiểm toán. Không dùng dữ liệu thật.

# B27-PQC-128 — Vietnamese Digital DNA Post-Quantum Cryptography
Phiên bản đặc tả 0.1.2 (2026-12-03), wire v1; mã thực thi giữ nguyên v0.1.1. Đây là bộ mật mã tích hợp (cryptographic suite), không phải primitive mới được NIST phê duyệt. Tác giả/định hướng CVNSS4.0: Long Ngo. Tên 128 biểu thị cấu hình mục tiêu ML-KEM category 1, không phải chứng minh 128 bit cho toàn giao thức.

## Mục đích, đặc điểm
Bảo toàn bản gốc tiếng Việt, tạo dấu vết ký hiệu xác thực được và bảo vệ dữ liệu bằng primitive hậu lượng tử chuẩn. Không lấy entropy từ ngôn ngữ; không thay đổi phép toán, tham số hay phân phối của ML-KEM/ML-DSA. DNA không nhận dạng duy nhất mọi văn bản, không chứng minh quyền tác giả hoặc nguồn gốc nếu thiếu hạ tầng tin cậy. DNA và hash gốc được giữ trong ciphertext. Không coi hash của văn bản dễ đoán là bí mật.

## Kiến trúc
1. UTF-8 hợp lệ (tối đa 65.536 byte), giữ nguyên bản gốc; NFC chỉ cho converter 5.0 Audit-Safe.
2. CVNSS4.0 → Base27 → SHA3-256 trên bản ghi phân miền gồm phiên bản, hash converter, chuỗi Base27; SHA3-256 riêng cho bản gốc.
3. Base27: alphabet 0-9A-Q, block 4 byte → 7 ký hiệu, đuôi 1/2/3 byte → 2/4/6 ký hiệu; trit = [floor(d/9)-1, floor(d/3)%3-1, d%3-1]. Không tăng entropy; không phải chuẩn mã hóa NIST. Ring108 CRT (Z/108 ≅ Z/4 × Z/27), GF(27) và TLWE là hướng nghiên cứu ngoài lõi bảo mật.
4. ML-KEM-512 tạo shared secret 32 byte; HKDF-SHA256 ràng buộc header; AES-256-GCM nonce 12 byte, tag 16 byte, AAD là header. ML-DSA-44 ký transcript phân miền gồm header, ciphertext, tag.
5. Bên nhận kiểm tra profile, codec hash, khóa tin cậy, chữ ký, decapsulation và tag trước khi trả bản rõ; đối chiếu DNA sau giải mã. Mọi lỗi trả về từ chối; replay chưa được ngăn chặn.
6. Provider prototype OpenSSL CLI + Node crypto. Không có HSM/secure keystore; server localhost chỉ một phiên.

## Tham số chuẩn (byte raw, không gồm DER/PEM)
| Thành phần | Public key | Private key | Ciphertext/chữ ký | Category |
|---|---:|---:|---:|---|
| ML-KEM-512 | 800 | 1632 | 768 | 1 |
| ML-DSA-44 | 1312 | 2560 | 2420 | 2 |

ML-KEM dựa trên Module-LWE với Rq=Zq[X]/(X^256+1), q=3329. ML-DSA dùng q=8380417, đa thức bậc <256, liên quan Module-LWE và Module-SIS. Không sửa các tham số để phù hợp Base27.
Hai primitive tạo overhead tối thiểu 3216 byte cho KEM ciphertext + signature + nonce + tag, chưa tính metadata, bản rõ, Base64, Base27. Với block đầy đủ Base27 tăng 75% số byte lưu ASCII so với binary; không tuyên bố nén dữ liệu.

## Ưu và nhược điểm
Ưu: primitive chuẩn, phân lớp rõ, hai dấu vết bảo toàn dữ liệu gốc và chuẩn tắc, test tái lập, có thể tích hợp SDK/hardware độc lập, khóa riêng cho KEM/chữ ký.
Nhược: khóa/chữ ký lớn; JSON/Base64/Base27 tăng dung lượng; OpenSSL CLI tạo file bí mật tạm, không đảm bảo xóa an toàn/constant-time toàn hệ thống; cùng họ lattice không đa dạng giả định; thiếu PKI, replay protection, forward secrecy, ACVP, kiểm toán độc lập; phụ thuộc converter độc quyền và phiên bản cụ thể. Browser Pages chỉ demo biểu diễn, không thực thi PQC. Chưa đo ESP32-S3. Không tự động thay RSA/ECC trong TLS/PKI.

## Áp dụng
| Use case | Hiện tại | Điều kiện trước production |
|---|---|---|
| Văn bản tiếng Việt, lưu trữ di sản | Dữ liệu mẫu/đào tạo | Lưu khóa lâu dài, định danh, timestamp, chính sách lưu giữ |
| AI/corpus/model/firmware | Thử nghiệm ký manifest, không phải ký số pháp lý | Manifest định dạng riêng, khóa ký offline, chống rollback, secure boot |
| GIS/GNSS/IoT | Thử nghiệm telemetry giả lập | Binary protocol, replay counter, quản lý thiết bị, benchmark RAM/flash/năng lượng |
| QR/âm thanh/ánh sáng | Thử nghiệm Base27 truyền gói | Framing, sửa lỗi, kiểm tra kích thước và giới hạn thiết bị |
| Chính phủ, ngân hàng, y tế, bí mật nhà nước | Không triển khai prototype | Kiểm toán, CMVP nếu yêu cầu, pháp lý, threat model riêng |
| TLS/VPN/PKI | Không thay thế tiêu chuẩn giao thức | Tích hợp profile PQC tiêu chuẩn được thẩm định, không dùng envelope tùy biến thay TLS |

## Mô hình đe dọa
Mục tiêu: bí mật nội dung và tính toàn vẹn gói, xác thực khóa người ký đã tin cậy; đối thủ chủ động sửa/xóa/chèn gói và thu thập lưu lượng. Không bảo vệ endpoint bị xâm nhập, lưu lượng phân tích metadata, replay, mất khóa, CA bị xâm phạm, giả mạo danh tính nếu provision sai. Không tuyên bố forward secrecy khi private key KEM dài hạn bị lộ. Không tuyên bố non-repudiation pháp lý.
Xem [NIST compliance](nist-compliance.md), [đặc tả wire](spec.md), [kiểm chứng lịch sử](verification-v0.1.1.md).

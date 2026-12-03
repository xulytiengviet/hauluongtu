# B27-PQC-128 — Ma trận đối chiếu NIST & cổng nghiệm thu
Ngày rà soát 2026-12-03. Phạm vi: prototype v0.1.1, đặc tả 0.1.2, wire v1. Không phải giấy chứng nhận.
Trạng thái: INTEGRATED = đã gọi primitive; FUNCTIONAL = bằng chứng smoke test lịch sử; GAP = thiếu bằng chứng/kiểm soát; REQUIRED = cổng nghiệm thu. Không tính phần trăm chứng nhận.

| Chuẩn | Phạm vi áp dụng | Hiện trạng | Bằng chứng bắt buộc |
|---|---|---|---|
| FIPS 203 + errata | ML-KEM-512 keygen/encap/decap; input validation, implicit rejection | INTEGRATED / FUNCTIONAL | ACVP vector chính thức đúng implementation/platform, malformed key/ciphertext, provider error handling |
| FIPS 204 + errata | ML-DSA-44 keygen/sign/verify | INTEGRATED / FUNCTIONAL | ACVP vector, context/mode/length/negative tests; xác minh encoding và key type |
| FIPS 202 | SHA3-256 | INTEGRATED | ACVP hash, canonical serialization + cross-language vectors |
| FIPS 197 + SP 800-38D | AES-256-GCM, IV 96 bit, tag 128 bit | INTEGRATED / FUNCTIONAL | KAT AES/GCM, IV uniqueness mỗi key, giới hạn usage, reject tag trước plaintext |
| SP 800-56C Rev.2, SP 800-227 | Dẫn xuất khóa / dùng KEM an toàn | PARTIAL | Xác nhận KDF, salt/info, context, key confirmation theo use case, security analysis; không mặc định HKDF hiện tại đã tuân thủ |
| SP 800-90A/B/C | DRBG, nguồn entropy, RBG construction | GAP | Bằng chứng entropy/provider, reseed, health test, failure path; không dùng DNA làm entropy |
| SP 800-57 Pt1 | Key lifecycle | GAP | Generation, trusted provisioning, separation, storage, rotation, revocation, backup, destruction, compromise recovery |
| FIPS 140-3, SP 800-140 series | Module boundary và yêu cầu bảo mật cấp module | GAP | Chọn module/OE/mode, security policy, self-test, SSP protection, roles/services, independent lab + CMVP |
| CAVP/ACVP | Algorithm validation | GAP | Kết quả vector chính thức và certificate phù hợp, không lấy smoke test làm validation |
| SP 800-227 / protocol engineering | Authentication, composition, replay, downgrade | PARTIAL | Formal threat model, peer binding, replay defense, key confirmation nếu cần, downgrade test, independent protocol audit |

FIPS 205/SLH-DSA là hướng mở rộng tùy cấu hình, không phải yêu cầu bắt buộc để ML-KEM-512/ML-DSA-44 đáp ứng chuẩn. Chưa tích hợp SLH-DSA. FN-DSA/HQC không nằm trong profile này.

## Cổng release (tất cả phải có bằng chứng, nếu không áp dụng cần giải trình)
- [ ] G1: đóng băng đặc tả canonical bytes, version, domain separation, codec hash, input limits, public key identity; review lỗi duplicate/overflow/Unicode.
- [ ] G2: pin provider, dependencies, container digest; signed reproducible build, SBOM, vulnerability scan; rà errata FIPS 203/204.
- [ ] G3: KAT/ACVP cho từng primitive, cross-provider interoperability, invalid keys/lengths, implicit rejection; lưu vector provenance và logs.
- [ ] G4: RNG/entropy, strict algorithm identity, verify key binding, zeroization, no secret temp files, constant-time/side-channel review, fault tests.
- [ ] G5: key lifecycle, trust/PKI, replay counter/window, audit logs không chứa bí mật, documented key confirmation, downgrade prevention, failure handling.
- [ ] G6: fuzzing và negative tests parser/AEAD/signature, resource exhaustion limits, malicious Unicode và malformed data; 0 lỗi nghiêm trọng chưa xử lý.
- [ ] G7: independent cryptographic protocol review; benchmark CPU/WASM/MCU theo môi trường công bố; test portability.
- [ ] G8: chọn module và operating environment phù hợp, security policy, CAVP/CMVP nếu cần tuyên bố FIPS validated; chứng chỉ và phạm vi kiểm chứng được.

Stable là cổng nội bộ sau kiểm toán; FIPS validated là trạng thái độc lập chỉ công bố khi có certificate hợp lệ đúng module, môi trường và approved mode. Không được diễn giải rằng cả CVNSS4.0/Base27 hoặc envelope đã được NIST phê duyệt.

## Tài liệu chính thức
- https://csrc.nist.gov/pubs/fips/203/final
- https://csrc.nist.gov/pubs/fips/204/final
- https://csrc.nist.gov/pubs/fips/202/final
- https://csrc.nist.gov/pubs/fips/197/final
- https://csrc.nist.gov/pubs/sp/800/38/d/final
- https://csrc.nist.gov/pubs/sp/800/56/c/r2/final
- https://csrc.nist.gov/pubs/sp/800/227/final
- https://csrc.nist.gov/Projects/Random-Bit-Generation/publications
- https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final
- https://csrc.nist.gov/Projects/cryptographic-algorithm-validation-program
- https://csrc.nist.gov/Projects/Cryptographic-Module-Validation-Program/fips-140-3-standards
- https://csrc.nist.gov/Projects/cryptographic-module-validation-program/validated-modules

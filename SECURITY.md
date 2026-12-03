# Security policy
B27-PQC-128 hiện là prototype nghiên cứu; không có bản production được hỗ trợ hoặc chứng nhận. Không dùng dữ liệu nhạy cảm, không cung cấp private key thật hay corpus riêng trong issue.
Báo cáo lỗi qua GitHub Security → Report a vulnerability nếu tính năng private reporting được bật; nếu chưa bật, liên hệ maintainer qua kênh riêng trước khi công bố. Chỉ gửi PoC tối thiểu bằng khóa/dữ liệu giả. Không đăng công khai bí mật.
Known gaps: temp-file secret exposure, unpinned runtime/provider, replay, key lifecycle, absence of external trust, side-channel assurance, ACVP/CMVP. See docs/nist-compliance.md.

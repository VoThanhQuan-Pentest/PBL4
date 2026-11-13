# Vận hành và phục hồi OTP trong local lab

Phạm vi: xác nhận các thao tác đổi email hoặc mật khẩu trên tài khoản local được
chọn rõ ràng bằng ID phía server. Email hiện tại phải được xác minh; khi đổi email,
ứng dụng xác nhận riêng cả email cũ và đích. OTP là lớp xác nhận thao tác, không
phải MFA hoặc cam kết phát hiện account takeover.

## Hành vi còn được giữ

- Backend ràng buộc challenge với user, phiên, auth version, thao tác, dữ liệu đích
  và policy version. Challenge hết hạn sau 5 phút; gửi lại có cooldown và giới hạn
  theo tài khoản/IP.
- Không lưu OTP plaintext. OTP sai bị giới hạn số lần thử; challenge hết hạn hoặc
  phiên/auth version thay đổi sẽ bị từ chối.
- Mutation và trạng thái xác nhận được commit trong cùng transaction. Email/mật khẩu
  chỉ đổi sau khi server kiểm tra đủ proof. Password change tăng auth version và thu
  hồi các phiên cũ.
- Pending data được scrub sau hoàn tất/hết hạn; retention giữ giới hạn theo cấu hình.
- OTP không phụ thuộc SIEM auth correlation và không phụ thuộc model.

## Local OTP test site

Site thử nghiệm dùng project `flare-otp-local`, bind `localhost:8088`, và bản sao
riêng của database/Redis. `local-otp-site.py prepare` chỉ import lên database đích
rỗng. Không áp dụng script lên production hoặc database không thuộc lab.

SMTP chỉ được đọc từ file owner-private, không shell-source, chỉ chấp nhận các key
mail đã allowlist. File mail không đưa vào snapshot hoặc báo cáo. Không ghi OTP,
mật khẩu hay cookie vào log/evidence.

Để bật allowlist cho đúng local test account, cần dùng cờ xác nhận chủ động:

```bash
python3 observability/scripts/local-otp-site.py enable --confirm-local-otp
```

Không bật allowlist rộng hoặc dùng user thật. Public registration vẫn tạo customer;
việc xác nhận thao tác chỉ áp dụng cho tài khoản local đã chọn.

`verify-local-otp-site.py` chỉ kiểm tra hành vi từ chối và không gửi email. Các
`observe-local-otp-action.py` / `observe-local-email-action.py` có thể đợi một thao
 tác do người dùng chủ động nhập trên website; observer chỉ đọc trạng thái DB, không
đọc OTP hoặc mật khẩu mới. Timeout không phải PASS và không dừng stack.

## Sau lỗi

| Tình huống | Kết quả |
|---|---|
| OTP sai hoặc hết hạn | Mutation không được ghi; challenge hết hạn phải tạo lại theo cooldown. |
| Phiên hoặc auth version đổi | Proof cũ mất hiệu lực; đăng nhập lại và tạo challenge mới. |
| SMTP lỗi trước khi gửi | Không mutation; kiểm tra mail transport rồi thử lại trong giới hạn. |
| Proof đã tiêu thụ, DB rollback | Không phục hồi proof cũ; cần yêu cầu mới. |
| Response mất sau commit | Kiểm tra trạng thái tài khoản trước khi gửi mutation mới; cùng action ID được xử lý idempotent. |
| Redis lỗi | OTP/session flow fail closed; không bỏ qua xác nhận để tiếp tục thao tác. |

Database migration không xóa bảng xác nhận OTP. Archive/purge V43 chỉ áp dụng các bảng AI,
AI incidents và cột AI; security events liên quan auth/session được giữ.

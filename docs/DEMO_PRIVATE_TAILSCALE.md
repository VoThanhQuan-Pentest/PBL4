# Demo nhiều máy khác mạng qua Tailscale riêng

Mục tiêu: Ubuntu của bạn host chương trình; máy quản trị và máy phụ ở các mạng khác nhau được cấp quyền vào cùng tailnet. Web chia sẻ bằng Tailscale Serve; không cần public Tunnel/Funnel hoặc chuyển tên miền. File này chỉ là hướng dẫn, không tự cài/bật gì trên máy nguồn.

## 1. Phạm vi demo và giới hạn phải giữ đúng

- Chạy bộ cài từ GitHub + image/model payload theo hướng dẫn đã bàn giao. Account của ứng dụng độc lập với account Tailscale.
- Có thể chuẩn bị demo login/logout, phân quyền, queue, account/session journey, scoring và decision theo dữ liệu quan sát đủ điều kiện. Account mới có thể thiếu baseline; không train/seed hoặc giả score để ép kết quả.
- Gateway hiện lấy IP từ TCP RemoteAddr và tự viết lại forwarded headers (`gateway/server.go`). Khi Serve proxy tới gateway loopback, IP trong log có thể là proxy. Không coi các header identity của Tailscale là danh tính đăng nhập ứng dụng hoặc tự tin header client gửi.
- `SiemPreventionService.canonicalPublicIp` từ chối loopback/private và dải 100.64.0.0/10. Vì vậy **chặn IP/same-source scan qua VPN/proxy chưa được coi là kịch bản đã hợp lệ**. Không bỏ kiểm tra IP bảo vệ chỉ để demo. Nếu cần phần này, phải thiết kế/kiểm chứng lab riêng và thay đổi nhỏ được thống nhất trước.
- Không sửa model, calibration, OTP, account nguồn hoặc cơ chế ban trong hướng dẫn kết nối này.

## 2. Chuẩn bị Tailscale

1. Chủ demo tạo tailnet Personal theo [quickstart chính thức](https://tailscale.com/docs/how-to/quickstart). Dùng danh tính cá nhân phù hợp; kiểm tra đang dùng gói Personal thay vì nhầm trial trả phí. Xem giới hạn hiện tại ở [free plans](https://tailscale.com/docs/account/manage-plans/free-plans-discounts).
2. Cài Tailscale trên Ubuntu server, máy quản trị và từng máy phụ theo đúng OS từ tài liệu chính thức. Đọc script trước khi chạy, không chép auth key vào chat/repo/Drive.
3. Mỗi người dùng danh tính của mình; chủ tailnet mời/cấp quyền đúng thành viên. Giới hạn số người dùng Tailscale không phải số account web dùng trong kịch bản.
4. Khi được chủ máy cho phép thực hiện trên server đích, đăng nhập từng máy, kiểm tra `tailscale status` và IP Tailscale. Không advertise exit node/subnet route vì demo này không cần.
5. Chốt access policy: máy phụ chỉ tới web; SSH/API quản trị dành cho máy/người quản trị. Không publish DB/Redis/ELK/worker. Không mở cổng router ra Internet.

## 3. Web HTTPS riêng

Sau khi chương trình trên server đích đã được cài và được phép chạy, xác nhận gateway web ở `http://127.0.0.1:8088` trên chính server.

Tailscale Serve chia sẻ tới tailnet theo [hướng dẫn Serve](https://tailscale.com/docs/features/tailscale-serve), với [CLI reference](https://tailscale.com/docs/reference/tailscale-cli/serve). Đối chiếu `tailscale serve --help` của bản đã cài trước khi dùng:

```bash
sudo tailscale serve --bg http://127.0.0.1:8088
tailscale serve status
```

Hoàn tất yêu cầu bật HTTPS/MagicDNS được CLI hiển thị nếu cần. Dùng URL HTTPS `device.tailnet.ts.net` thực tế được cấp, không đoán hostname và không thay A record flarefitness.site để trỏ về private IP.

Cấu hình CORS/hostname/cookie trên server theo URL này trong private override, giữ đúng HTTPS và cơ chế OTP. Các máy phụ phải được cấp quyền trong tailnet và bật Tailscale để truy cập. Kiểm tra không có Funnel public còn cấu hình từ lần thử khác; đừng bật Funnel để chữa lỗi access policy.

## 4. App SOC trên máy quản trị

Giữ API loopback 8089 tại server. Từ máy quản trị được phép SSH qua tailnet, thay user/IP đúng thực tế:

```bash
ssh -N -L 18089:127.0.0.1:8089 admin@IP_TAILSCALE_SERVER
```

Trong terminal khác trên máy quản trị chạy app Linux tương thích:

```bash
FLARE_SOC_SERVER_ORIGIN=http://127.0.0.1:18089 /duong-dan/FlareSecurityMonitor/bin/FlareSecurityMonitor
```

Không chia sẻ account SOC quản trị cho máy test. App Windows cần gói Windows tương ứng; không chạy binary Linux bằng cách đổi tên.

## 5. Kiểm tra khi chủ demo yêu cầu chạy

1. Hai máy phụ ở hai mạng khác nhau đều vào được URL private; một máy chưa có quyền không truy cập được.
2. Dùng account web riêng và ghi máy/account/phiên/thao tác/thời gian. Xác nhận log và journey đúng tài khoản, không trộn IP proxy thành bằng chứng nhiều máy dùng cùng IP thật.
3. So hoạt động web với SOC/ELK; xác nhận model thực đã nạp, ghi đúng decision và giới hạn baseline/coverage. Không coi UI có nhãn AI là bằng chứng AI đã xử lý hành động.
4. Trên đường proxy này, chưa nghiệm thu các kết luận IP ban/same-source. Không sửa thuật toán hoặc ràng buộc IP trong lúc chỉ cài mạng.
5. Ghi URL private, máy được phép, cách mở SOC tunnel, kết quả và mục còn thiếu vào checkpoint máy đích, không ghi secret.

## 6. Khi dừng demo

Dừng chương trình bằng đúng Compose wrapper, giữ volume/model. Chỉ tắt Serve theo cú pháp phù hợp bản đang cài nếu muốn dừng chia sẻ; không reset cấu hình Serve của dịch vụ khác. Có thể disconnect Tailscale hoặc thu hồi quyền thiết bị không dùng nữa. Không public Funnel, sửa DNS hoặc khởi động máy nguồn chỉ để viết/copy hướng dẫn này.

### Nội dung bổ sung vào prompt của Codex trên server

> Phương án kết nối đã chọn là demo riêng qua Tailscale ở nhiều mạng. Thay giai đoạn Cloudflare/public Internet bằng hướng dẫn DEMO_PRIVATE_TAILSCALE.md. Mặc định không AWS, Cloudflare Tunnel, Funnel hoặc mở port router. Hoàn thành cài app/image/model/ELK theo payload, rồi cấu hình private Serve và SSH tunnel cho SOC khi chủ máy cho phép chạy. Cấu hình app theo URL HTTPS tailnet thực. Giữ nguyên model/OTP/ban logic. Ghi rõ giới hạn IP proxy và việc Block IP từ chối dải Tailscale; không coi kịch bản IP ban đã nghiệm thu. Chỉ hỏi danh tính/credential/thiết bị và thông tin kết nối thực sự còn thiếu, không đưa secret vào chat.

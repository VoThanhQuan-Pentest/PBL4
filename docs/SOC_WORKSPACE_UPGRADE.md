# Giao diện SOC và danh sách sự cố chỉ đọc

Nhánh `codex/soc-incident-workspace-upgrade` chỉ sửa giao diện, API đọc và việc trình bày/lọc/gộp danh sách.

## Phần đã thu gọn

Đã hoàn lại toàn bộ chỉnh sửa trong `PostloginSnapshotService`, `PostloginDecisionService` và kiểm thử guard đi kèm. Đã bỏ job nền `SiemEvidenceLinkIndexer` và migration V43. Backend chạy trên schema V42 hiện có; không thêm bảng, cột hay quá trình ghi bằng chứng.

Các truy vấn gộp sử dụng tham chiếu tài liệu, ID sự kiện của rule, attempt đã được xác thực và trace đã tồn tại. Gộp trước khi đếm/phân trang, giữ mức độ cao nhất. Ca đã nhận hoặc có ghi chú/thao tác được giữ riêng. Không suy diễn trùng từ IP/thời gian và không coi mọi log liên quan tài khoản là đầu vào AI. Khi dữ liệu cũ không đủ liên kết, các ca vẫn hiện riêng.

## Hành vi giao diện

- Đăng nhập thành công vào Dashboard; Account watchlist ở sidebar.
- Queue bỏ bộ lọc Tier, backend vẫn theo vai trò L1/L2. Nguồn: Tất cả, ELK, AI, ELK + AI.
- Queue và Block IP có lịch chọn khoảng ngày/giờ, không giới hạn 7/31 ngày và từ chối tương lai; hiển thị dữ liệu còn lưu.
- Tiêu đề/cell/tooltip được chỉnh trong hai bảng liên quan, không áp cách dựng cell mới lên toàn app.
- Rules & AI và hành trình chỉ đọc thông tin có sẵn; không thêm thao tác quản trị model/hold.
- Block IP phân biệt SOC/rule/nguồn chưa xác định. AI chỉ hiện chặn thực sự; hệ thống hiện chưa có writer AI chặn IP nên bộ lọc này có thể trống.
- Elasticsearch thiếu log không làm mất incident đang có trong DB; giao diện ghi rõ dữ liệu chưa có/không truy cập được.

## Bản cục bộ đã áp dụng

`artifacts/soc-workspace/local-runtime.json` ghi image app và kết quả đối chiếu cấu hình, mount, trạng thái được bảo vệ, schema và các container khác.

Bản app mới: `desktop-client/target/list-ui-local-20261110/FlareSecurityMonitor/bin/FlareSecurityMonitor`.

Web: `http://127.0.0.1:8088`. API app: `http://127.0.0.1:8089`. Thông tin đăng nhập giữ trong file local hiện có, không sao chép mật khẩu vào tài liệu này.

Backend local chỉ thay các lớp phục vụ danh sách trong JAR nền đang chạy, giữ Spring Boot 3.5.16, toàn bộ thư viện, migration và các lớp không liên quan. Desktop local giữ bộ JavaFX/runtime/Jackson đang dùng. Cấu hình Maven trên nhánh nền khai báo phiên bản khác; thay đổi phiên bản nền không nằm trong đợt sửa này.

Ngưỡng 30 GiB của công cụ nâng cấp toàn SIEM không được dùng làm điều kiện cho bản sửa UI/danh sách. Các script nâng cấp toàn SIEM cũ không bị sửa hay vô hiệu hóa.

## Kiểm chứng

- 34 kiểm thử backend, gồm 12 kiểm thử truy vấn trên MySQL V42 tạm, không dùng database lab.
- 175 ca desktop: 169 qua, 6 live/AWS bỏ qua.
- API thực với SOC L1: lọc ELK/AI/kết hợp, Block IP, catalog, thống kê AI, khoảng lịch sử và hành trình đều thành công.
- Client Java từ gói desktop với thư viện giữ nguyên đã đọc thành công các DTO thực từ backend mới.
- Có thể xem báo cáo hiện tại tại `artifacts/soc-workspace/verification.json`. Báo cáo của bản prototype trước đó đã được thay bằng kết quả bản thu gọn.

Để build lại gói local có cùng nền:

```bash
python3 observability/scripts/build-soc-list-runtime.py \
  --base-jar /tmp/soc-lists-original-backend.jar \
  --source-base d7460e2 --change-base 60b5059 \
  --output backend/target/backend-list-ui-runtime.jar
python3 desktop-client/scripts/package-local-lists.py \
  --base-image '/home/quan/PBL4(UpdateFromPBL3)/desktop-client/target/dist-release.3mu5BWLb/FlareSecurityMonitor' \
  --output desktop-client/target/list-ui-local-next/FlareSecurityMonitor
```

Các receipt lưu SHA256 của gói nền, gói mới và danh sách lớp/resource thay đổi. Gói nền và image cũ được giữ để quay lại nếu cần. Không tự chạy quy trình nâng cấp ELK/model khi chỉ cập nhật UI và danh sách.

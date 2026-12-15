# Flare Demo Traffic trên Windows 11 x64

Giải nén ZIP vào ổ đĩa cục bộ rồi mở **Start.cmd**. Dùng mục `--list`,
`--plan all` hoặc `--version` nếu chỉ muốn xem thông tin. Gói chứa sẵn Node,
Playwright và Chromium. So sánh SHA256 của ZIP với mã được gửi kèm trước khi mở.

1. Chọn bài bằng mã, số, danh sách phân tách dấu phẩy, dải số hoặc `all`.
   Mục chỉ có fixture sẽ ghi `SKIPPED`. Nhập C để bắt đầu.
2. Nhập tài khoản CUSTOMER thử khi được hỏi. Mật khẩu không hiển thị.
3. Gửi request ID canary cho người vận hành SOC. Người vận hành xác nhận
   `READY`, `can_start`, rule đã đồng bộ và không còn validation run hoạt động.
   Trước bài IP, xác nhận access event của canary, public IP và mạng quản trị riêng.
4. Thực hiện thao tác phía SOC trên chính incident đã đối chiếu. Trong terminal
   nhập K rồi Enter để kiểm tra, N để xác nhận điểm chờ, S để bỏ qua hoặc Q để dừng.
   Ctrl+C cũng dừng. Với bài chờ TTL, chọn 15 phút trong SOC Desktop.
5. Lấy `summary.txt`, `summary.json` và `events.ndjson` theo đường dẫn tool in.
   Đối chiếu incident, thao tác và ACK trong SOC. Mã HTTP từ tool là quan sát local.
   Verdict backend chỉ có trong lượt chạy chính thức của Validation Center.

Tool chạy trên hostname Flare cố định. SOC operator chịu trách nhiệm xác nhận
phục hồi truy cập, gỡ riêng block của lượt nếu cần và dừng automation đã arm.

## Build và kiểm tra

Chạy `python3 frontend/scripts/soc-demo/package-windows.py /path/to/new.zip` từ
checkout V53 có Node, npm và Python 3.11+. Packager dùng lockfile frontend,
cài với lifecycle scripts tắt, đối chiếu npm audit cho module được đóng gói,
kiểm tra checksum Node và lấy Chromium Windows qua bản Playwright đã khóa.
Manifest ghi commit nền cùng hash các script từ worktree.

Kiểm chứng ZIP trên Windows 11 x64 bằng tài khoản thường. Chạy trong đường dẫn
có tiếng Việt và dấu cách. Dùng fixture và một cửa sổ Flare đã được phép để
kiểm chứng browser headed và kết quả SOC. ZIP build trên Linux chưa chứng minh
được môi trường Windows thật.

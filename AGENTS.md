<!-- CODEX-CONTEXT-POLICY:START -->
## Codex project rules

### Scope and execution

- Tìm kiếm bằng `rg`, `git grep` hoặc tên file trước khi mở nhiều file.
- Chỉ đọc file, tài liệu và dependency liên quan trực tiếp; không quét toàn bộ repository hoặc đọc lại file chưa thay đổi nếu không cần.
- Tuân thủ kiến trúc và convention hiện có; không tạo kiến trúc song song khi có thể mở rộng phần hiện hữu.
- Hoàn thành thay đổi an toàn, kiểm tra `git diff`, rồi chạy kiểm chứng nhỏ nhất có ý nghĩa trước khi mở rộng test suite.
- Không tạo tài liệu hoặc kế hoạch dài nếu người dùng không yêu cầu. Chỉ dùng subagent khi phần việc độc lập giúp tiết kiệm đáng kể thời gian hoặc nâng độ tin cậy.
- Không tự thay đổi secret, credential hoặc file môi trường. Kiểm tra nội dung và sự cần thiết trước khi chạy script từ skill.

### Skill selection

- Chỉ chọn skill đang bật và thực sự khớp với thay đổi; không giả định một skill bị tắt hoặc không có vẫn khả dụng.
- Dùng skill API/interface khi thay đổi contract quan sát được; dùng skill review khi người dùng yêu cầu review hoặc chuẩn bị merge; dùng skill hardening cho thay đổi liên quan trust boundary.
- Với UI, chỉ dùng skill thiết kế/review khi nhiệm vụ thật sự liên quan giao diện và giữ nguyên stack hiện hữu trừ khi người dùng yêu cầu migration. Chỉ dùng guidance React/Next khi phần đang sửa thực sự dùng React/Next.
- Chỉ dùng skill context khi phiên làm việc, log hoặc repository context đủ lớn để cần compaction, handoff hoặc context budgeting.
<!-- CODEX-CONTEXT-POLICY:END -->

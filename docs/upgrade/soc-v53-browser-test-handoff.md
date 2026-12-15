# Bàn giao Flare Security Monitor V53 và kịch bản kiểm thử trình duyệt

## Kiến trúc và phiên bản

- Website Flare Fitness dùng Vite và JavaScript. Gateway Go/Coraza nhận request, thực thi chính sách IP, ghi nhận ACK và chuyển request qua Nginx đến Spring Boot. MySQL lưu nghiệp vụ, incident, bằng chứng và quyết định. Redis quản lý trạng thái phiên, rate limit và OTP.
- Filebeat và Logstash đưa access logs, security events và gateway events vào Elasticsearch. Kibana chạy 13 rules mỗi phút. Backend đối chiếu nguồn sự kiện rồi tạo incident hoặc quyết định phản ứng. JavaFX kết nối API SOC qua tunnel TLS, dùng dashboard, queue, History, Block IP/account, Rules và Validation Center.
- AWS dùng hai EC2 8 GiB theo Free plan. Web chạy ứng dụng, gateway, DB và Filebeat. Monitor chạy Elasticsearch, Logstash, Kibana và rule-control mTLS. Hồ sơ Monitor8 và watcher giám sát RAM, disk, OOM và restart.
- Backend V53 có bản vá đối chiếu timestamp MySQL/Logstash ở commit `21083c2`. Desktop đang trỏ tới bản V53 r2. Dữ liệu đã rehearsal V44 → V53 trên bản sao trước cutover. OpenTelemetry, Collector, API trace và nút trace đã gỡ. Request ID, audit, security logs và telemetry xác thực vẫn được sử dụng.
- Một vai trò SOC, không có AI. Automation mặc định OFF về hành vi. SOC arm một kịch bản, trong 30 phút, với tối đa năm IP public chính xác. Phản ứng là IP block hoặc thu hồi đúng phiên nguồn. Khóa tài khoản là thao tác thủ công. Không suy phiên hoặc tài khoản từ NAT.

## Phần đã xác minh

- 13 rules được preview, publish, readback trên Kibana thật và đồng bộ vào SOC catalog. Nhịp 1 phút được giữ. Rule heuristic cũ đã được vô hiệu hóa.
- Ba mồi đi qua gateway, backend, Filebeat, Logstash và Elasticsearch. Guest tạo ca có đúng bằng chứng và không có tài khoản phản ứng.
- Cả ba mồi tự động thu hồi đúng A1 với HTTP 401, còn A2 và B1 trả 200. Thu hồi thủ công cũng đạt. Khóa/mở tài khoản thử, đối soát thao tác và đóng ca/History đã kiểm chứng.
- Tự động chặn IP có gateway ACK và Chromium nhận 403. Hết TTL và gỡ lúc đang chặn đều khôi phục 200. Sau gỡ không xuất hiện block mới trong 65 giây quan sát. Thử phát lại cùng alert native ba lần khi vẫn arm, trong ELK cô lập, giữ một quyết định trạng thái RELEASED.
- JavaFX đã render dữ liệu AWS. Bài mất tunnel và nối lại xác nhận ghi chú chưa lưu còn nguyên và cùng phiên SOC tải lại được dữ liệu.

Bằng chứng AWS nằm tại `observability/runtime/monitor8-local/cloud-release-20261121/resume/acceptance-report.json`. Soak cuối ghi tiến độ trong `followup/desktop-soak-progress.private.json`. Chỉ đọc `followup/followup-result.json` sau khi được tạo để kết luận soak, và đọc `followup/stopped.json` để xác nhận cả hai máy đã dừng. Các file này thuộc cùng thư mục cloud release. Health tại một thời điểm không thay thế kết quả đủ 60 phút.

## Cách tổ chức tool trình duyệt

Dùng Playwright Chromium headed và phối hợp với SOC API riêng. Tham chiếu `frontend/scripts/soc-demo/runner.mjs` và `protocol.mjs`. Runner sẵn có dùng JSON Lines, origin cố định của lab và các thao tác `BASELINE`, `DECOY`, `AFTER_RESPONSE`. Phần điều phối tạo validation run và challenge qua API SOC. Browser giữ cookie gốc, thực hiện bước đã cấp và trả status cùng request ID. API SOC đọc verdict của backend trước khi ghi PASS.

- Dùng hai tài khoản CUSTOMER thử riêng trong file mode 0600. Mở ba browser context A1, A2 và B1. A1/A2 dùng cùng tài khoản A. B1 dùng tài khoản B. Phiên SOC đi qua tunnel riêng và credential SOC không được đưa vào browser runner.
- Trước mỗi bài, đợi pipeline READY, readiness can_start, website HTTP 200 và chưa có test run tồn đọng. Xác nhận đúng IP public qua access log của request canary. Chặn IP ảnh hưởng mọi phiên cùng NAT.
- Chạy bài theo thứ tự để không ảnh hưởng lẫn nhau: Guest, thu hồi phiên, chặn IP hết hạn, chặn IP rồi gỡ thủ công, xử lý/History. Mỗi run có deadline. Timeout hay kết quả thiếu bằng chứng được ghi INCONCLUSIVE.
- Chỉ đo bằng thao tác thuộc lab và endpoint thử đã định. Dùng fixture cô lập cho các rule cần log mô phỏng. Lưu request ID, run/incident/decision ID, policy version, HTTP status, thời gian và verdict. Loại cookie, mật khẩu, JWT và challenge khỏi báo cáo.

| Kịch bản | Thao tác | Bằng chứng PASS |
|---|---|---|
| Guest | Context không đăng nhập, chọn một mồi | 404/no-store, mã mồi đúng, incident không có account target |
| Thu hồi tự động | Arm AUTO_SESSION_REVOKE, chạy riêng từng mồi bằng A1 | Baseline 200/200/200, mồi 404, quyết định nguồn chính xác, sau phản ứng 401/200/200 |
| Thu hồi thủ công | Nhận ca gốc, thu hồi phiên nguồn đã xác minh | A1 bị từ chối, A2/B1 giữ phiên, History có thao tác |
| Chặn IP hết hạn | Chạy AUTO_IP_BLOCK trong Validation Center với request đọc thường qua probe | Policy ACK, các context cùng IP nhận 403, website quay lại 200 sau TTL |
| Gỡ IP | Lượt mới có bằng chứng mới, gỡ khi block còn hiệu lực | Có ACK, website 200, không có quyết định chặn lặp trong khoảng theo dõi |
| Khóa account | Khóa rồi mở tài khoản thử A bằng thao tác SOC thủ công | B vẫn đăng nhập, token A cũ bị từ chối, A đăng nhập mới thành công |
| Mất tunnel | Nhập ghi chú chưa lưu, ngắt rồi nối lại tunnel | Ghi chú còn nguyên và cùng phiên SOC tải dữ liệu trở lại |

Ba mồi GET cố định tại `/api/demo/decoy-admin-backup`, `/api/demo/decoy-server-config` và `/api/demo/decoy-internal-export`. Dùng `/api/demo/validation-probe` cho kiểm chứng phiên. Để điều phối, tái sử dụng luồng `/api/siem/v2/validation-runs` và `/api/siem/v2/automation` với request ID, version và GET đối soát khi thao tác chưa rõ kết quả. Mở ca và kiểm thử trên phiên hiện hữu, không tạo kết quả giả bằng status do client tự báo.

## Danh mục rules để hiển thị trong tool

Các rule cảnh báo gồm request rate, scan endpoint, brute force, password spraying, distributed login failures, CRS SQLi/XSS/traversal, sensitive paths, authenticated authorization failures, lỗi 5xx, scanner user-agent và decoy. Đọc `backend/src/main/resources/soc/demo-rules.ndjson` để lấy catalog và revision đã duyệt. Phân biệt ngưỡng phát hiện native với điều kiện phản ứng tự động. Server quyết định từ bằng chứng nguồn. HTTP 429 không phải sai mật khẩu. Tài khoản cùng NAT không đủ chứng minh danh tính nguồn.

Kết thúc mỗi lượt bằng dừng phiên automation, gỡ riêng block còn hiệu lực của lượt đó, xác nhận website lại 200 và lưu verdict. Khi kết thúc cửa sổ AWS, chờ cả hai EC2 `stopped` và kiểm tra ba EBS volume còn gắn.

# Bàn giao Ubuntu Server qua USB

Ngày lập: 2026-11-10. Phạm vi: chuyển bản web/backend/SOC hiện tại sang máy Ubuntu Server riêng, giữ model, không thêm AI ban IP, không nâng framework/ELK. Đây là kế hoạch cho Codex CLI thực hiện trên máy đích; chưa phải chứng nhận đã triển khai Internet.

## 1. Chọn bản bàn giao

- Repository: https://github.com/VoThanhQuan-Pentest/PBL4
- Nhánh: `codex/soc-incident-workspace-upgrade`. Ghi commit đầy đủ vào `RELEASE_COMMIT.txt` khi đóng gói; checkout đúng commit đó.
- Nguồn đã kiểm chứng: 34 test backend; 169 test desktop qua, 6 live/AWS bỏ qua. Xem `artifacts/soc-workspace/verification.json`.
- Bản runtime backend đang chạy giữ Spring Boot **3.5.16**, schema **V42**. POM của nhánh nền khai báo phiên bản khác. **Không chạy `docker compose up --build` hoặc Maven để thay thế runtime đã bàn giao.** Build từ POM là một bản ứng viên khác, cần nghiệm thu riêng.
- Backend: `flare/siem-app:soc-lists-90cd4780186b`, image ID `sha256:ddf45d630e89f56b8b26df857216b55b9af938f0567ca4c21e4a42ec369c1eff`.
- Nginx: `flare/siem-nginx:20261023-r1`; gateway: `flare/siem-gateway:20261023-r1`; worker: `flare/postlogin-worker:auth-shadow-20261024-r2`. Đối chiếu ID đầy đủ trong inventory USB, không chỉ tin tag.
- AI hiện hỗ trợ chấm điểm và policy tạm giữ thao tác; **chưa có writer AI tự ban IP**. Không bổ sung chức năng này trong đợt chuyển server.

## 2. Model: chuyển bản phục vụ, không train lại

GitHub chứa code loader, kiểm chứng, worker và cấu hình mẫu; USB chứa các artifact model. Không cần GPU cho worker phục vụ hiện tại. Dùng đúng image worker, không cài lại Python/sklearn tùy ý trên host.

Gói model tối thiểu:

```text
model-runtime/
  model-v1/
    manifest.json
    model-state.json
    calibration.json
  auth-shadow-20261024-a-42-b07e6bfac1b9/
    manifest.json
    model-state.json
    admission.json
    resource-receipt.json
    offline-receipt.json
```

- Model chính: `postlogin-legacy-f3-project-v1`.
- SHA256 manifest chính: `7baa6304d138647db3c4c9c6ef9176fe63f425ec861a1c5b5561865ac8f97784`.
- SHA256 manifest auth-shadow: `e63df6cac025deee2b7a474b02a073ae1f8bc8213d931498d7f530cdf615f600`.
- Kiểm tra state/calibration/admission theo hash liên kết trong manifest và theo `SHA256SUMS` USB. Hash chỉ kiểm tra tính nguyên vẹn; đối chiếu bản nguồn tin cậy trước khi nạp.
- Giữ nguyên feature order, calibration, ngưỡng, model version và provenance. Không fit, recalibrate, mở training/holdout hoặc gọi script export/training để tái tạo model đã có.
- Model chính có provenance `DEMO_ONLY_RULE_DISTILLATION`, scope lab/đồ án. Chạy ổn trên server không tự biến nó thành model đã được chứng minh trên dữ liệu thực.
- Mount model read-only. Worker `UEBA_POSTLOGIN_SERVING_ONLY=true`, không publish port worker. Model chính ở `/run/model`, shadow ở `/run/auth-shadow`.
- Đặt `UEBA_POSTLOGIN_MANIFEST_SHA256`/`SIEM_POSTLOGIN_MANIFEST_SHA256` và các biến auth-shadow đúng hash. Tên/hash không phải credential.
- Giai đoạn đầu dùng policy **OBSERVE** ở máy đích; không sao chép máy móc trạng thái enforce, operator hold hay allowlist của lab. OTP/rate limit hiện hữu vẫn hoạt động. Không coi score percentile là xác suất tấn công.

## 3. Nội dung USB và phần không mang theo

```text
flare-ubuntu-handoff/
  START_HERE.md
  CODEX_SERVER_TASK.md
  RELEASE_COMMIT.txt
  PBL4.bundle
  runtime-inventory.json
  model-runtime/...
  SHA256SUMS
  images.tar.gz              # xuất thẳng ra USB, không lưu tạm vào ổ đang gần đầy
  desktop/                  # tùy chọn; app chạy trên máy quản trị, không chạy trên server
```

Không mang nguyên thư mục dự án chứa `.env`, `.secrets`, `~/.codex`, mật khẩu đăng nhập, raw log, lịch sử trình duyệt, database volume, training/holdout. Không commit model binary/dữ liệu private lên GitHub.

Mặc định dùng database mới, project/volume mới ở server; không ảnh hưởng database nguồn. Nếu cần giữ tài khoản/lịch sử cũ: lập bước export/restore MySQL nhất quán, mã hóa riêng, xác minh người sở hữu cho phép chuyển dữ liệu sang máy bạn. Không copy `/var/lib/mysql` đang chạy, không tự dump dữ liệu trong bước chuẩn bị này. Model artifact không bao gồm baseline/hành trình của tài khoản; database mới sẽ cần tích lũy lịch sử hợp lệ.

Các image custom hiện nằm ở Docker local, **git clone không tải được chúng**. Trước khi rút USB phải xuất các image theo inventory. Dùng dung lượng image thực tế và dung lượng USB để dự trù; image save có thể lớn hơn tổng layer chia sẻ đang hiển thị. Dùng USB exFAT/ext4 nếu archive vượt 4 GiB; tar giữ permission bên trong. Không dùng FAT32 cho file lớn.

Ví dụ từ thư mục bàn giao trên USB, sau khi kiểm tra mount thật và đường dẫn:

```bash
set -o pipefail
docker image save \
  flare/siem-app:soc-lists-90cd4780186b \
  flare/siem-nginx:20261023-r1 \
  flare/siem-gateway:20261023-r1 \
  flare/postlogin-worker:auth-shadow-20261024-r2 \
  mysql:8.4 redis:7-alpine \
  docker.elastic.co/elasticsearch/elasticsearch:9.4.2 \
  docker.elastic.co/logstash/logstash:9.4.2 \
  docker.elastic.co/kibana/kibana:9.4.2 \
  docker.elastic.co/beats/filebeat:9.4.2 \
  | gzip -1 > images.tar.gz.partial
mv images.tar.gz.partial images.tar.gz
sha256sum images.tar.gz > IMAGES_SHA256SUMS
sync
```

Lệnh chỉ hợp lệ khi tag khớp inventory image đang chạy. Nếu tag không có hoặc đã trỏ image khác, dừng để gắn tên bàn giao riêng vào đúng image ID; không pull bản mới thay thế. Initializer image nginx nền cũng phải được xuất hoặc pull đúng digest trong Compose. Không ghi đè archive tồn tại; dùng thư mục mới. Archive `.partial` không được coi là thành công. Kiểm tra `gzip -t images.tar.gz`, `sha256sum -c IMAGES_SHA256SUMS` trước khi rút USB. Copy desktop dưới dạng tar nếu USB không giữ quyền thực thi/hardlink.

## 4. Cài Ubuntu và kiểm tra máy đích

1. Chủ máy sao lưu dữ liệu, tự xác nhận ổ đích trước khi cài **Ubuntu Server 24.04 LTS amd64**. Codex không được tự phân vùng/format ổ. Không cần giao diện desktop.
2. Tạo tài khoản quản trị riêng, bật OpenSSH trong bộ cài, dùng Ethernet; cấu hình máy không sleep khi đang phục vụ. Giữ một console tại máy để tránh tự khóa SSH.
3. Kiểm tra `lscpu`, `free -h`, `lsblk -f`, `df -h`, `timedatectl`, kết nối DNS/Internet. Đối chiếu `amd64` với inventory image. Không dùng image amd64 trên ARM rồi coi hiệu năng là tương đương.
4. RAM 16 GiB: ngân sách ban đầu app 1 GiB, MySQL 1 GiB, Redis 128–256 MiB, worker 512 MiB, gateway/Nginx/Filebeat khoảng 1 GiB, Elasticsearch container 4 GiB với heap 2 GiB, Logstash 1.5 GiB, Kibana 1.25 GiB; phần còn lại dành host/cache và đỉnh tải. Đây là cấu hình khởi đầu, cần đo; không hứa số người dùng từ RAM.
5. Dung lượng phải đủ image nén + image giải nén + DB/log + backup và phần trống dự phòng. SSD 512 GB là đề xuất, không phải gate cố định. Không sao chép ngưỡng 30 GiB của công cụ nâng cấp toàn SIEM làm điều kiện tùy tiện cho việc khác.
6. Cài công cụ cơ bản, không cần Maven/Java/Node trên host nếu chỉ chạy image:

```bash
sudo apt update
sudo apt install -y ca-certificates curl git python3 jq openssh-server tmux
sudo systemctl enable --now ssh
```

## 5. Docker và Codex CLI

Cài Docker Engine + Compose plugin theo [Docker Ubuntu apt repository](https://docs.docker.com/engine/install/ubuntu/), đọc lệnh trước khi chạy. Không gỡ Docker đã có trên máy dùng chung. Các bước cho Ubuntu mới:

```bash
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc
```

Tạo `/etc/apt/sources.list.d/docker.sources` với `Types: deb`, `URIs: https://download.docker.com/linux/ubuntu`, `Suites: noble`, `Components: stable`, `Architectures: amd64`, `Signed-By: /etc/apt/keyrings/docker.asc`; xác minh đúng OS trước khi dùng `noble`.

```bash
sudo apt update
sudo apt install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
sudo systemctl enable --now docker
sudo docker run --rm hello-world
sudo docker compose version
```

Chỉ cấp Docker group cho tài khoản quản trị tin cậy nếu cần; quyền Docker tương đương quyền root. Kiểm tra published port bằng `ss` và từ máy ngoài, không chỉ dựa vào UFW vì Docker có quy tắc mạng riêng.

Cài Codex CLI theo [OpenAI Docs](https://learn.chatgpt.com/docs/codex/cli). Có thể tải installer về file để kiểm tra rồi mới chạy, thay vì pipe thẳng vào shell:

```bash
curl -fsSL https://chatgpt.com/codex/install.sh -o /tmp/codex-install.sh
less /tmp/codex-install.sh
sh /tmp/codex-install.sh
```

Mở terminal mới nếu PATH chưa cập nhật. Kiểm tra `codex --version`, đăng nhập bằng `codex login --device-auth`; mở link trên máy có trình duyệt. Device login cần được tài khoản/workspace cho phép; xem [headless authentication](https://learn.chatgpt.com/docs/auth). Không mang auth cache của máy nguồn qua USB; Codex CLI cần Internet và tài khoản có quyền sử dụng, không phải agent chạy model offline từ USB.

## 6. Nhận bản code và runtime

1. Mount USB bằng tài khoản quản trị. Kiểm tra checksum tại thư mục bàn giao: `sha256sum -c SHA256SUMS`, và checksum/archive image riêng nếu có.
2. Tạo thư mục ứng dụng, ví dụ `/srv/flare/repo` và private deployment `/srv/flare/deploy` do tài khoản quản trị sở hữu. Không chạy trực tiếp trên USB.
3. Online: `git clone --branch codex/soc-incident-workspace-upgrade https://github.com/VoThanhQuan-Pentest/PBL4.git /srv/flare/repo`; repository private cần quyền GitHub riêng. Offline code: `git clone /duong-dan-usb/PBL4.bundle /srv/flare/repo`.
4. Đọc `RELEASE_COMMIT.txt`, `git checkout --detach <commit>`; so `git rev-parse HEAD`. Không tự pull HEAD mới trong quá trình nghiệm thu.
5. Nạp image bằng `gzip -dc /duong-dan-usb/images.tar.gz | sudo docker image load`, bật `pipefail`, kiểm tra image ID với inventory. Archive image không thay thế model bind mount.
6. Copy `model-runtime` vào `/srv/flare/deploy/runtime/`, xác minh hash và quyền đọc cho UID/GID worker. Không `chmod -R 777`. Giữ mount read-only. Không chạy script lab có đường dẫn `/home/quan` hay yêu cầu checkpoint cũ trên máy mới.

## 7. Tạo cấu hình máy đích và database mới

Codex tạo file cấu hình riêng ở `/srv/flare/deploy`, không sửa Compose lab hoặc credentials nguồn. Dùng Compose hiện có làm cơ sở, tạo override máy đích rõ ràng; không xây kiến trúc/framework mới.

Các đầu việc bắt buộc:

- Dùng project Compose riêng `flare-server`, named volumes riêng. Kiểm tra không trùng subnet LAN/VPN/Docker hiện có. Không dùng tên external volume cũ từ máy nguồn.
- Pin image ID/tag đã bàn giao, `pull_policy: never` cho image custom; bỏ build khi chạy. Giữ schema V42 của image đã kiểm chứng.
- Tạo credential mới cho MySQL/Redis/JWT và token liên dịch vụ ở máy đích; backend/worker dùng cùng worker token, backend/gateway dùng cùng prevention token. File private quyền 600/thư mục 700; không in giá trị qua chat hoặc `compose config` công khai.
- Tạo PKI Elasticsearch đúng hostname service, tài khoản writer cho Logstash và reader cho backend/Filebeat theo cấu hình repo. Gắn CA/password file đúng vị trí. Không tắt TLS/auth để khắc phục lỗi kết nối. Provider IPInfo/AbuseIPDB chưa có key phải báo không sẵn sàng, không giả lập dữ liệu thật.
- SMTP/OTP: chủ sở hữu nhập credential trên máy đích; không dùng Mailpit làm mail thật. Trước khi test thật, xác minh gửi mail/OTP trên tài khoản test được phép. Không tự đổi mật khẩu tài khoản nguồn.
- Backend: CORS chỉ origin tên miền thực; secure cookie khi HTTPS, trusted proxy là CIDR chính xác, không `0.0.0.0/0`. Xác minh URL redirect/frontend/API cùng origin.
- Model: cấu hình serving-only và cả hai manifest. Đối chiếu các biến cần thiết từ `runtime-inventory.json` (inventory chỉ chứa tên biến, không chứa secret). Auth-shadow giữ shadow; postlogin bắt đầu OBSERVE. Thiếu model không được báo AI đang hoạt động.
- Đặt `SIEM_PREVENTION_DEMO_ENABLED=false`, protected management IP/VPN subnet đúng máy quản trị. Không tự kích hoạt enforcement hoặc chuyển chế độ recurrence.
- Web origin chỉ bind `127.0.0.1:8088`, SOC API `127.0.0.1:8089`; MySQL/Redis/worker/Elasticsearch/Logstash không publish ra Internet. Kibana chỉ loopback/private nếu cần.
- Thiết lập `vm.max_map_count` theo yêu cầu đúng Elasticsearch 9.4.2 đã pin, kiểm tra bootstrap và file descriptor bằng tài liệu phiên bản; không sao chép giá trị cũ tùy ý.
- Log rotation Docker; retention index/log được thống nhất với chủ dữ liệu trước khi bật xóa tự động. Cấu hình giới hạn RAM/CPU và healthcheck, restart policy cho từng service. Không dùng swap để thay thế thiếu RAM Elasticsearch.

Codex phải lưu **lệnh Compose đầy đủ** cùng thứ tự `-f`, env-file và project vào wrapper local `flare-compose` để mọi lần status/start/stop dùng cùng cấu hình. Xác minh cấu hình bằng `config --quiet`; bản render chứa secret chỉ lưu private khi cần.

Khởi động theo nhóm bằng wrapper đã tạo:

```bash
./flare-compose up -d --no-build --pull never db redis
./flare-compose up -d --no-build --pull never elasticsearch
# Khởi tạo TLS/user/role xong và health đạt rồi mới tiếp tục.
./flare-compose up -d --no-build --pull never logstash kibana postlogin-worker
./flare-compose up -d --no-build --pull never app nginx gateway filebeat
./flare-compose ps
```

Initializer dependency phải có đúng image/quyền để tạo thư mục log; không bỏ dependency để ép chạy. Trên DB rỗng: Flyway của **image bàn giao** tạo schema, kiểm tra MAX version 42. Đọc quy trình bootstrap tài khoản hiện có trước khi tạo admin/SOC/tài khoản test; không giả định tài khoản lab đã tồn tại hoặc hardcode mật khẩu. Nếu DB chứa dữ liệu, dừng trước mọi restore/seed có thể ghi đè.

## 8. Nghiệm thu local trước khi public

Không lấy trạng thái máy nguồn làm PASS cho máy đích. Nguồn hiện có Elasticsearch unhealthy; cần chẩn đoán riêng bằng log/health trên máy đích, không copy lỗi và không tự xóa index để làm xanh.

1. Tất cả service cần thiết healthy; không OOM/restart loop. Backend `/actuator/health` trong container và worker `/health` xác nhận model thực đã nạp, đúng manifest, serving-only.
2. Web vào được, đăng nhập/OTP/logout hoạt động. SOC từ client mới mở Dashboard; API đủ quyền, L1/L2 không đọc chéo phạm vi.
3. Queue lọc ELK/AI/cả hai, lịch quá khứ, block source và journey đọc được; rỗng thì hiển thị đúng không có dữ liệu, không seed tấn công để che lỗi.
4. Một chuỗi HTTP test được phép xuất hiện ở Nginx → Filebeat → Logstash → Elasticsearch và incident tương ứng. Test AI xác nhận event đủ coverage và quyết định được lưu; thiếu baseline ghi đúng trạng thái, không train để ép PASS.
5. Đo CPU/RAM bằng `docker stats --no-stream`, dung lượng, tốc độ log tăng, độ trễ trong kịch bản tải đã thống nhất. Không hứa capacity từ số RAM. Lưu kết quả sau 30–60 phút và một lần restart/reboot có lịch trước khi công bố sẵn sàng.
6. Kiểm tra backup DB theo phương thức nhất quán và diễn tập restore vào DB/container riêng. Không tự backup raw data vào repo hoặc restore đè live.

## 9. Cloudflare Tunnel và app từ xa

Sau khi local đạt, chủ tên miền thêm domain vào Cloudflare và hoàn tất DNS theo hướng dẫn. Dùng named tunnel, hostname ổn định, không dùng Quick Tunnel làm cấu hình lâu dài. Xem [Cloudflare get started](https://developers.cloudflare.com/tunnel/get-started/).

- Chạy `cloudflared` dưới dạng service trên host; route hostname web tới **gateway web** `http://127.0.0.1:8088`, không đi tắt tới Nginx/backend làm mất prevention. Giữ token trong file private, tránh paste vào lịch sử/chat.
- Chỉ public web; SOC API, SSH và Kibana dùng mạng quản trị riêng. Phương án ban đầu ít sửa app nhất: SSH qua VPN, forward cổng API về máy quản trị.
- Kiểm tra IP thật qua toàn chuỗi Cloudflare → cloudflared → gateway → Nginx → backend. Đọc code gateway xử lý proxy hiện có trước khi cấu hình; nếu chưa hỗ trợ đúng, ghi rõ thay đổi adapter tối thiểu và kiểm thử trước khi bật chặn. Không chỉ thêm header mà bỏ ranh giới tin cậy.
- Kiểm thử header giả từ đường truy cập trực tiếp không thể đổi IP nạn nhân; kiểm tra hai client khác IP cho log phân biệt đúng. Không public origin khác cho phép bypass Tunnel.
- Xác nhận HTTPS, secure cookie, login/OTP, URL frontend, IP log và đường chặn gateway. Cloudflare chặn ở edge phải phân biệt với rule/AI của chương trình.
- Khi chưa kiểm chứng IP, giữ chặn tự động không hoạt động cho kịch bản public; không tuyên bố AI/rule ban đúng người.

Từ máy quản trị, sau khi SSH/VPN đã hoạt động (thay user/IP):

```bash
ssh -N -L 18089:127.0.0.1:8089 admin@IP_VPN_SERVER
```

Mở terminal khác trên **máy quản trị**:

```bash
FLARE_SOC_SERVER_ORIGIN=http://127.0.0.1:18089 /duong-dan/FlareSecurityMonitor/bin/FlareSecurityMonitor
```

App Linux đã đóng gói chỉ dùng trên máy Linux tương thích; máy Windows cần build gói desktop Windows riêng, không chạy binary Linux bằng cách đổi tên. Không đưa Cloudflare Access browser challenge trước API rồi giả định client Java tự đăng nhập được.

## 10. Bàn giao và rollback

- Lưu `server-checkpoint.json`: commit, image ID, model manifest hash, schema, đường cấu hình/wrapper, bước hoàn tất, test đạt/lỗi, việc đang chạy và bước tiếp theo. Không ghi secret. Checkpoint là mốc tiếp tục, không phải lệnh ngắt tiến trình đang chạy.
- Chủ máy xác nhận cách start/status/stop, backup, log rotation, quyền truy cập và điều kiện máy mất điện/mạng. Ghi rõ máy ở nhà không bảo đảm uptime.
- Lỗi public: ngừng route/service tunnel để rút truy cập ngoài, giữ dữ liệu/container phục vụ chẩn đoán. Lỗi app: quay image đã xác minh trên cùng schema tương thích. Giữ image/volume cũ đến khi nghiệm thu.
- Không `docker compose down -v`, `docker system prune --volumes`, Flyway repair, xóa DB/index, merge main, nâng stack hay bật AI ban IP trong đợt này.

## Prompt giao cho Codex CLI

Đọc `CODEX_SERVER_TASK.md` trong gói USB. Chạy Codex trong `/srv/flare/repo` bằng tài khoản quản trị thường, chỉ sudo cho lệnh cần thiết. Agent không thể tự xác nhận ổ cài Ubuntu, đăng nhập Cloudflare/OpenAI hoặc lấy credential chưa được chủ tài khoản cung cấp; những bước đó phải có người thao tác. USB mang code/model/image, không thay thế Internet để Codex hoạt động.

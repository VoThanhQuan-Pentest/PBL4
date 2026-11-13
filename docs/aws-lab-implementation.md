# In-place rollout SOC một queue

Runbook cho bản V43 không có AI/UEBA. Web và Monitor EC2 hiện có được giữ nguyên;
không chạy `terraform apply`, `destroy`, tạo EC2 mới, `down -v` hay `volume prune`.

## Release đang vận hành — 13/11/2026

Runtime hiện hữu dùng `/srv/flare/repo`, Compose project `flare-server` và wrapper
`/srv/flare/deploy/flare-compose`. Release V43 được cutover bằng
`deploy-existing-server-v43.py`; checkpoint riêng tư nằm tại
`/srv/flare/deploy/releases/soc-v43-20261113/`. Systemd `flare-demo.service` gọi wrapper
này khi EC2 khởi động lại. Cấu hình mới không có worker hoặc mount AI.

Full schema-42 backup đã restore kiểm chứng, rồi AI SQL/model artifacts được archive
với receipt trước migration. Thư mục release giữ cấu hình cũ, image rollback có checksum,
restore receipt, archive receipt và acceptance. Các volume MySQL/Redis/ELK vẫn được giữ.

Runtime này dùng gateway TLS: backend gọi `https://app.flarefitness.site:8082` qua
địa chỉ gateway nội bộ và xác thực chứng chỉ bằng hostname. Kibana đang dùng space
`default`, nên backend đặt `SIEM_ELASTICSEARCH_ALERT_INDEX=.alerts-security.alerts-default`;
role `flare_siem_reader` chỉ có `read`/`view_index_metadata` trên logs và alert của space
đó. Thay đổi JAR/alias được ghi tại `alert-index-amendment.json`.

Nghiệm thu API live xác nhận cả hai account SOC cũ trả role `SOC`, đầy đủ capabilities,
Admin riêng, customer 403, endpoint AI 404, ELK alert sync/logs và gateway APPLIED.
JavaFX đã render dashboard từ AWS qua TLS/SSM. Desktop mới được cài vào launcher
`flare-soc-aws`, có giữ bản trước V43. Lần test sau dùng `flare-aws-demo start`, rồi
`flare-soc-aws`; đăng nhập lại AWS bằng `aws login --profile flare-signin` nếu phiên hết hạn.

Sau nghiệm thu ngày 13/11/2026, Web và Monitor đã được stop bằng EC2 Stop.
Cả ba EBS volume vẫn attached đúng instance: Web giữ `vol-0d982489e7db264a6`;
Monitor giữ `vol-083943ebae8650cc5` và `vol-085560cffbafae790`.

## Mục tiêu phát hành

- Backend dùng ELK rules và auth correlation dựa trên sự kiện xác thực thô đã quan sát.
- Ứng dụng SOC có một vai trò `SOC`, một incident queue và các thao tác response hiện có. `Admin` vẫn riêng.
- Tất cả account cũ có role SOC L1/L2/analyst được đổi thành `SOC`; giữ id, username, password hash và tăng `auth_version` để buộc đăng nhập lại.
- OTP, session version, thu hồi phiên, cô lập tài khoản, response/recovery verification và gateway ACK được giữ.
- Bảng/model AI và AI incidents được archive rồi xóa. Control đã duyệt được chuyển sang case MANUAL với lịch sử audit; case không có control và dữ liệu model không còn trong DB sau migration.

EC2 hiện hữu theo lab inventory: Web `i-0740371b276b1f296`, Monitor `i-00b945b767fa67a90`. Dùng đúng IP/EIP hiện ghi trong inventory, xác minh SSH host trước khi chạy. Các IP không được dùng làm căn cứ thay thế kiểm tra host key.

## Trình tự phát hành

`deploy-web.sh` chạy trên máy quản trị sau khi đã có AWS-only Web bundle và provider keys riêng. Script rsync source nhưng không chạm `.env`, backups, secrets hay các volume dữ liệu; sau đó trên Web:

1. Kiểm tra Compose/Redis-volume gate.
2. Tạo full MySQL schema-42 snapshot dưới `observability/runtime/private-backups/aws/` với mode `0600`.
3. Import snapshot vào MySQL disposable `--network none`, kiểm tra table core, Flyway version và lưu receipt restore riêng.
4. Dừng app và worker cũ theo Docker Compose labels. Monitor/Elasticsearch không dừng.
5. Export các AI DB tables, AI-linked incidents/history, model volume và runtime AI artifacts vào `observability/runtime/private-backups/ai-archives/`. Manifest liệt kê SHA-256 từng payload; MySQL giữ receipt checksum/count trước khi migration được phép chạy.
6. Xóa chính xác worker/init containers, model volume `flare_ueba-model-data`, token worker và các runtime AI paths đã archive. Không dùng lệnh prune.
7. Build và start app/nginx/gateway/Filebeat mới. Flyway V43 đối chiếu archive counts với DB dừng, kiểm tra unresolved control/gateway state, chuyển control và role rồi mới drop bảng/cột AI.
8. Chạy readiness gate cho gateway, Redis, recovery API, ELK reader TLS và Filebeat mTLS. Kiểm tra xong mới cập nhật logrotate certificate state.

Migration dừng trước khi xóa dữ liệu nếu thiếu archive receipt, receipt quá 24 giờ/sai checksum schema hoặc số dòng khác DB, còn containment `PENDING/FAILED`, signature gateway đang `PUBLISHING/DEACTIVATING`, signature `ACTIVE` thiếu approve/test hash, hoặc IP block đang hoạt động nhưng chưa có gateway ACK. Hoàn tất xử lý đó rồi chụp archive mới.

Nếu schema 42 chỉ có policy post-login mặc định `OFF` và không còn AI data/AI incidents, V43 không bắt buộc archive rỗng. Khi có bất kỳ AI row, policy thay đổi, hold, model hoặc incident nào thì archive có receipt là bắt buộc.

## Chuẩn bị bundle và chạy deploy

```bash
WEB_HOST=ubuntu@<web-eip> AWS_WEB_BUNDLE_DIR="$PWD/.secrets/aws-lab/web-bundle-<id>" \
AWS_PROVIDER_KEYS_DIR="$PWD/.secrets/aws-lab/web-bundle-<id>/prevention" \
  ./observability/scripts/deploy-web.sh
```

Bundle phải là AWS-only, owner-private. Không đưa `.env`, password, certificate private key,
archive SQL hoặc JSON account credentials vào Git/chat. Full DB backup và AI archive chỉ
được xem ở private runtime directory trên máy sở hữu. Giữ file cho đến khi nghiệm thu và
rollback checkpoint đã đóng.

Sau deploy, mở tunnel SSH tới Web recovery port và chạy:

```bash
I_OWN_THIS_TARGET=yes WEB_HOST=ubuntu@<web-eip> MONITOR_HOST=ubuntu@<monitor-eip> \
FLARE_LAB_TARGET=http://<web-eip> FLARE_LAB_ALLOWED_HOST=<web-eip> \
  observability/scripts/verify-aws-lab.sh
```

Kiểm tra SOC sign-in bằng credential file riêng có `accounts.soc`, quyền Admin/customer,
incident queue, auth correlation, OTP/session behavior, signature propose/test/activate/ACK,
response recovery, IP intelligence và ELK trace. Không dùng test làm thay đổi incident thật;
workflow acceptance chỉ được trỏ tới fixture/case được chỉ định rõ. Monitor phải còn healthy,
EBS mounted và nhận đúng trace từ Web.

## Tắt EC2 sau khi nghiệm thu

Sau khi các acceptance gate đều pass, dừng đúng hai EC2 để ngừng compute charge.
`stop-instances` giữ nguyên EBS root/data volume, Docker volumes, MySQL,
Elasticsearch và hàng đợi log trên disk. Không terminate instance, xóa volume/snapshot
hoặc chạy Terraform destroy.

```bash
aws ec2 stop-instances --instance-ids i-0740371b276b1f296 i-00b945b767fa67a90
aws ec2 wait instance-stopped --instance-ids i-0740371b276b1f296 i-00b945b767fa67a90
aws ec2 describe-instances --instance-ids i-0740371b276b1f296 i-00b945b767fa67a90 \
  --query 'Reservations[].Instances[].{Id:InstanceId,State:State.Name}' --output table
aws ec2 describe-volumes \
  --filters Name=attachment.instance-id,Values=i-0740371b276b1f296,i-00b945b767fa67a90 \
  --query 'Volumes[].{Id:VolumeId,State:State,Attachments:Attachments[].InstanceId}' --output table
```

Xác nhận hai instance ở trạng thái `stopped` và các EBS volume còn attached.
Lần test sau có thể start lại cùng instance; dữ liệu dịch vụ vẫn nằm trên volume.

## Phục hồi

Trước khi V43 chạy, deploy abort không thay đổi schema hoặc dữ liệu AI; khắc phục gate rồi chạy lại.
Sau khi V43 bắt đầu, MySQL DDL không rollback nguyên tử. Không chạy binary cũ trên schema 43.
Nếu migration/health check lỗi sau DDL, giữ Web ở trạng thái dừng, lưu failure evidence, rồi phục hồi
full schema-42 backup cùng release image/config tương ứng trong cửa sổ bảo trì. Sau restore cần
đảm bảo session/token version vẫn vô hiệu hóa phiên cũ trước khi mở Web. Không xóa EBS, MySQL,
Redis hay Monitor data để “làm sạch” lỗi.

## Local schema-42 database

```bash
observability/scripts/local-lab.sh archive-v43
observability/scripts/local-lab.sh up
observability/scripts/local-lab.sh verify
```

`archive-v43` lưu full database backup, dừng app và worker cũ, export AI data cùng model/runtime
files, ghi receipt rồi chỉ xóa các worker container/model volume/runtime AI đã archive. MySQL và
Elastic được giữ chạy để phục vụ export; app ở trạng thái dừng cho tới khi `up` apply V43. Nếu
archive thất bại thì không chạy migration. Không dùng `down -v` hoặc Docker prune.

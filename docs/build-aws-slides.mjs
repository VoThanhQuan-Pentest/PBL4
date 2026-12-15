import fs from 'node:fs/promises';
import path from 'node:path';
import {pathToFileURL} from 'node:url';

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const skill = process.env.SLIDES_SKILL_DIR;
const modules = process.env.RUNTIME_NODE_MODULES;
const python = process.env.RUNTIME_PYTHON;
if (!skill || !modules || !python) throw new Error('Set bundled runtime and skill paths');
const {Presentation, PresentationFile} = await import(pathToFileURL(path.join(modules, '@oai/artifact-tool/dist/artifact_tool.mjs')).href);
const {finalizePresentation, resolvePresentationFont} = await import(pathToFileURL(path.join(skill, 'container_tools/artifact_tool_utils.mjs')).href);
const font = resolvePresentationFont({fontFamily: 'DejaVu Sans'});
const build = path.join(root, 'observability/runtime/artifact-qa/slides-aws-final');
await fs.mkdir(build, {recursive: true});
const content = [
 ['Giám sát bảo mật Flare Fitness', ['Đề tài 515 và ứng dụng SOC Client Server', 'Triển khai và kiểm thử AWS ngày 30 tháng 9 năm 2026']],
 ['Phạm vi PBL3 và PBL4', ['PBL3 tập trung vào website thương mại điện tử theo phạm vi tác giả cung cấp.', 'PBL4 bổ sung ELK, JavaFX SOC, phân tích hành vi tài khoản và gateway bảo vệ HTTP.', 'AWS sử dụng hai EC2 với ngân sách lab giới hạn.']],
 ['Mô hình Client–Server', ['JavaFX gửi REST request tới Spring Boot qua SSH tunnel.', 'Backend kiểm tra phiên, CSRF và quyền SOC trước khi xử lý.', 'MySQL lưu incident và lịch sử. Elasticsearch cung cấp log và alert liên quan.']],
 ['Thiết kế AWS hai EC2', ['Web 10.20.10.10 chạy website, backend, gateway, MySQL, Redis và UEBA worker.', 'Monitor 10.20.10.20 chạy Elasticsearch, Logstash và Kibana.', 'Web gửi log qua mTLS 5044 và đọc Elasticsearch qua HTTPS 9200 private.']],
 ['Pipeline ELK', ['Filebeat đọc access log, security event và quyết định gateway.', 'Logstash chuẩn hóa trường, lọc dữ liệu nhạy cảm và bổ sung GeoIP.', 'Elasticsearch lưu sự kiện. Kibana và JavaFX hiển thị dữ liệu theo mục đích sử dụng.']],
 ['Quy trình SOC L1 và L2', ['L1 nhận incident, xem bằng chứng, ghi chú và chuyển ca cần điều tra sâu.', 'L2 xử lý ca được chuyển, kết luận và quản lý biện pháp bảo vệ theo quyền.', 'Hệ thống lưu người thực hiện, thời gian và lịch sử thay đổi.']],
 ['Chữ ký và phòng vệ HTTP', ['Chữ ký đi qua DRAFT, kiểm thử, phê duyệt và gateway ACK trước khi ACTIVE.', 'Mẫu GET /.env minh họa request bị chặn trước backend.', 'Ba lần khớp trong 60 giây có thể tạo ban IP tạm thời 15 phút.']],
 ['UEBA và dữ liệu demo', ['Isolation Forest chấm điểm các cửa sổ hành vi tài khoản.', 'Huấn luyện từ lịch sử bình thường trước khi sinh mẫu bất thường.', 'Model tổng hợp mang nhãn DEMO_ONLY. Tài khoản thiếu baseline phải được hiển thị rõ.']],
 ['GeoIP và thông tin IP', ['GeoIP thể hiện vị trí nguồn khi địa chỉ phù hợp để định vị.', 'IPinfo Lite cung cấp quốc gia và ASN. AbuseIPDB cung cấp bằng chứng báo cáo lạm dụng.', 'REAL, DEMO_ONLY và UNAVAILABLE phân biệt dữ liệu thật, mẫu và kết quả chưa có.']],
 ['Kết quả AWS', ['JavaFX đăng nhập L1, lưu nhận ca trên server và render dữ liệu cloud.', 'L1 ghi chú rồi chuyển L2. L2 nhận và đóng, history ghi đúng actor và thời gian.', 'Customer không có quyền SIEM. L1 không activate chữ ký hoặc đóng ca nguy cơ cao.']],
 ['Độ trễ đo trong lab', ['Access log 30 trên 30 đạt 15 giây. p50 4,994 giây và p95 5,136 giây.', 'Incident UI 30 trên 30 đạt 90 giây. p50 29,721 giây và p95 29,777 giây.', 'UI đo từ commit fixture đã đóng cửa sổ tới table model JavaFX. Không bao gồm thu thập HTTP trước đó.']],
 ['Phục hồi và dữ liệu', ['Hai EC2 stop start giữ dữ liệu, model và policy. Mười trace lúc Monitor tắt đều về ELK sau bật lại.', 'SQL restore trong MySQL local cô lập giữ schema 27 và dữ liệu snapshot.', 'Model restore tính score được. Space Kibana tạm có ba dashboard và sáu rule disabled.']],
 ['Giới hạn phần học máy', ['Model dùng dữ liệu tổng hợp DEMO_ONLY. Risk engine kết hợp model với quy tắc.', 'ModelStore riêng trên 30 vector bất thường và 100 vector bình thường có TP 0, FN 30, FP 0, TN 100.', 'Cần thêm dữ liệu và hiệu chỉnh. Không coi các incident do risk engine tạo là accuracy của riêng AI.']],
 ['Chi phí và bài demo', ['Giới hạn 40 USD, ngưỡng dự toán trước triển khai 30 USD.', 'Demo 15 phút gồm kiến trúc, website/log, SOC, chữ ký, thông tin IP và UEBA.', 'Theo dõi giờ chạy. EBS và IPv4 vẫn có thể tính phí khi EC2 đã dừng.']],
];
const presentation = Presentation.create({slideSize:{width:1280,height:720}});
for (let index=0; index<content.length; index++) {
 const [heading, paragraphs] = content[index];
 const slide=presentation.slides.add(); slide.background.fill='#FFFFFF';
 const title=slide.shapes.add({geometry:'textbox',position:{left:80,top:62,width:1120,height:index===0?150:100},fill:'none',line:{fill:'none',width:0}});
 title.text=heading; title.text.style={typeface:font,fontSize:index===0?60:44,bold:true,color:'#142735',autoFit:'none'};
 for(let j=0;j<paragraphs.length;j++) {
  const box=slide.shapes.add({geometry:'textbox',position:{left:84,top:(index===0?275:215)+j*130,width:1100,height:115},fill:'none',line:{fill:'none',width:0}});
  box.text=paragraphs[j]; box.text.style={typeface:font,fontSize:30,color:'#263238',autoFit:'none'};
 }
 slide.speakerNotes.textFrame.setText('Nguồn: docs/aws-report-final.md và kết quả AWS ngày 30/09/2026, gồm runtime verification, WAF lifecycle, JavaFX live, CSV latency và restore. ModelStore vector evaluation là thử nghiệm đơn giản riêng, không phải kết quả sản xuất. Công nghệ: https://ipinfo.io/developers/lite-api và https://docs.abuseipdb.com/. EC2: https://aws.amazon.com/ec2/instance-types/m7i/.');
 const preview=await presentation.export({slide,format:'png',scale:1});
 await fs.writeFile(path.join(build,`slide-${index+1}.png`),new Uint8Array(await preview.arrayBuffer()));
}
const candidate=path.join(build,'candidate.pptx');
await (await PresentationFile.exportPptx(presentation)).save(candidate);
await finalizePresentation({workspaceDir:root,candidatePath:candidate,
 finalPath:path.join(root,'docs/delivery/slides-515-trien-khai-aws.pptx'),
 pythonExecutable:python, explicitTotalSlideCount:14,
 integrityValidatorPath:path.join(skill,'container_tools/inspect_presentation_package_integrity.py'),
 layoutValidatorPath:path.join(skill,'container_tools/inspect_presentation_layout_geometry.py'),
 layoutArgs:['--expected-slide-size-emu','12192000,6858000','--validate-heading-fit'],
 fontPolicy:{basis:'design',families:[font]}, verifyArtifactToolImport:true,
 receiptPath:path.join(build,'validation.json')});
console.log('Prepared 14 editable slides with measured AWS results and ML limitations.');

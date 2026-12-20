### 9.1 Đóng góp của đồ án

Đồ án đặt ra một câu hỏi rất hẹp: một lỗi triển khai ECC có thể được **tái lập, đo, vá và kiểm chứng lại** trong một phòng thí nghiệm đóng, đến mức nào? Bảy đóng góp dưới đây là câu trả lời, và mỗi đóng góp đều gắn với một chương mà người đọc có thể tự kiểm tra.

1. **Bốn track tấn công có vòng lặp đề bài đầy đủ (chương 4, chương 8).** Track D (invalid-curve / small-subgroup trên receiver ECDH), Track E (rò rỉ nonce ECDSA và HNP), Track F (kênh phụ thời gian) và Track G (chính sách xác minh chữ ký) đều chạy theo cùng một vòng lặp: tấn công trên hồ sơ lỗi → đổi **một** tệp tham số sang hồ sơ `fixed` → tấn công lại với solver, corpus, seed và ngân sách giữ nguyên. Cả bốn vòng lặp trong `evidence/` đều cho verdict `fixed_verified`, và `attack_unchanged = true` ở cả bốn. Giá trị của đóng góp này không nằm ở chữ `fixed_verified`, mà ở chỗ chỉ có một biến thay đổi giữa hai lần chạy.

2. **Một corpus công khai có nhãn, có băm và tự kiểm chứng (chương 7).** Corpus `{{CORPUS_RANGE}}` gồm {{REGISTRY_ARTIFACTS}} artifact (số đếm sinh từ `data/public-corpus/registry.json`), mỗi artifact ghi `sha256`, `size` và `media_type`; nhãn chỉ có ba giá trị (`synthetic`, `historical`, `ctf-style`) và được kiểm bằng enum của schema. Registry được tái sinh bằng lệnh và có test dựng lại rồi so với bản đã commit, nên "corpus bị lệch khỏi registry" là một lỗi build chứ không phải một rủi ro âm thầm.

3. **Một bộ quy tắc trạng thái trung thực cho {{N_CVE}} hồ sơ CVE (chương 6).** Bảy hồ sơ D7 cho kết quả 2 `reproduced`, 4 `partially_reproduced`, 0 `literature_only`, 1 `blocked`. Trạng thái được **suy ra** từ trường dữ liệu của dossier, không phải gõ tay; và bốn hồ sơ `partially_reproduced` nói thẳng giới hạn của mình: hai hồ sơ (PuTTY, pyca/cryptography) tái lập **lớp lỗi** bằng dữ liệu synthetic, go-jose được thử trên **bản dựng thật** nhưng chỉ đạt partial vì `crypto/elliptic` của stdlib chặn lại trước khi khai thác trọn vẹn, còn OpenPGP.js đo được oracle residue trên bản dựng thật mà không thử khôi phục trọn khoá. Đây là đóng góp về phương pháp: nó cho phép một báo cáo nói "tôi chưa làm được" mà vẫn hữu ích.

4. **Một quy trình tách bằng chứng để commit (mục 7.7, phụ lục 10.1).** `evidence/extract_evidence.py` áp dụng {{EVIDENCE_RULES}} quy tắc mà chính script liệt kê trong docstring của nó, dừng ngay khi một quy tắc bị vi phạm, và tạo ra `evidence/` gồm {{EVIDENCE_COUNTS}} không chứa ground truth, không chứa đường dẫn tuyệt đối và không chứa khoá bí mật. Trước đó, toàn bộ bằng chứng chạy thật chỉ tồn tại trên host đo.

5. **Một phương pháp đo kênh phụ có kiểm chứng (mục 4.3).** Ba thành phần thường bị bỏ qua đã được thực hiện: (i) ngưỡng phân loại được học trên nửa đầu của lần đo và chấm điểm trên nửa sau, với nhãn holdout không bao giờ đưa cho bộ học ngưỡng; (ii) kết quả null trên target tổng hợp constant-time được bổ sung bằng một **âm tính đối chứng trên số học P-256 thật**, cho thấy cùng pipeline vẫn phát hiện được chênh thời gian thật khi implementation không constant-time; (iii) hai mức kết luận — phát hiện rò rỉ và khôi phục khoá — được tách riêng thay vì gộp làm một.

6. **Một hệ thống sản phẩm để thử nghiệm, không chỉ một bộ script (chương 3, chương 7).** Sàn swap EVM cục bộ với Router EIP-712, backend và DApp, envelope JWE, năm vùng tin cậy, container hardening, sáu hồ sơ triển khai, sao lưu/khôi phục có kiểm chứng digest và bốn job CI. Các track tấn công nhắm vào chính hệ thống này, nên tác động của một lỗi được đo trên một sản phẩm có người dùng giả lập chứ không phải trên một hàm thư viện.

7. **Một bộ quy tắc kiểm tra đầu vào X25519 tách riêng (mục 3.7).** ADR 0013 đặt các quy tắc kiểm tra cho X25519 — một họ phép toán khác hẳn ECDH trên đường cong Weierstrass — thay vì áp đặt cùng một bộ quy tắc cho mọi sơ đồ.

### 9.2 Giới hạn của đồ án

Danh sách này được viết để người đọc không phải tự tìm, và nó không được rút gọn theo từng chương:

- **Host đo không đạt chuẩn của đề bài cho phép đo CVE.** Toàn bộ phép đo thời gian chạy trên Linux aarch64, bộ đếm `clock_gettime(CLOCK_MONOTONIC)` với độ phân giải đo được 40,00 ns, không ghim nhân, không kiểm soát turbo; `host_suitable_for_cve_timing = false`. Phép đo chuẩn ở mức ~300 ns trên host x86_64 có ghim nhân **chưa được thực hiện** và không có số liệu nào được suy ra cho nó.
- **Đường cong toy minh hoạ cơ chế, không ngoại suy được.** Các thí nghiệm trên `toy16`–`toy32` và các đường cong giảng dạy không nói gì về mức an toàn của đường cong chuẩn. Báo cáo không tuyên bố P-256 hay bất kỳ đường cong chuẩn nào bị phá, và không tuyên bố khóa của sản phẩm nào bị lộ.
- **Track D đã ghép CRT trên receiver P-256 thật nhưng chưa phủ đủ 256 bit.** Nhánh P-256 (đo 18/12, đo lại 19/12/2026) ghim 19/19 residue ở bản so sánh cả điểm (modulus ≈ 2^84,118) và 1/19 ở bản x-only; `d = null` ở cả ba receiver, còn ≈ 2^171,882 ứng viên, và khôi phục đầy đủ đòi hỏi tích các bậc nhỏ ≥ `n` (mục 4.1.4, ADR 0014). Receiver là mô hình do repo tự viết, không phải thư viện sản phẩm.
- **Track E đã có sweep theo số chữ ký `N` và bảng hồ sơ lattice, nhưng chưa có đối chiếu công cụ ngoài.** Sweep cho vùng chuyển tiếp `N ∈ [64, 76]` trên P-521 với 9 bit cao bằng 0; CI của `N = 68` và `N = 72` còn chồng nhau nên không kết luận được ngưỡng. Mọi số trong bảng lattice đến từ `fpylll` và bộ ký của lab; `δ` đo được mô tả vector cấu trúc chứ không phải chất lượng LLL (mục 4.2.5).
- **Hai trong bảy hồ sơ CVE chỉ tái lập ở mức lớp lỗi** (dữ liệu synthetic), một hồ sơ (go-jose) chạy trên bản dựng thật nhưng bị stdlib chặn nên chỉ đạt partial, một hồ sơ chỉ dừng ở tài liệu và một hồ sơ bị chặn ở mức phát hiện.
- **Cách ly solver của Track E, F, G là trong cùng tiến trình** (giới hạn L4); evaluator vẫn xác minh bằng toán và ground truth không lọt vào artifact công khai, nhưng đây không phải một sandbox hệ điều hành.
- **Baseline A với 20 trial mỗi ô chưa đủ để công bố khoảng tin cậy**, theo chính tài liệu của baseline đó.
- **Bằng chứng có hai bản.** `runs/` nguyên bản bị `.gitignore` và chỉ có trên host đo; `evidence/` là bản biên tập đi kèm repo, gồm bốn vòng lặp mới nhất, sweep `N`, hồ sơ lattice và tám tệp bằng chứng Track F (holdout FP/FN, âm tính đối chứng P-256). Hai thứ **không** vào `evidence/` vì chứa thông tin do tấn công thu được: `candidate.json` của Track D (khoá `d` trên đường cong toy) và `p256_crt.json` (`d mod M`); số liệu tổng hợp của chúng nằm trong mục 4.1.4 và `docs/experiments/track-d.md` §D06.
- **CI không chạy `make cycle`, `make run-track`, `make report`, `make dashboard`**; bốn hồ sơ lỗi chỉ được parse chứ không được dựng stack thật; CI không ghim image theo digest.

### 9.3 Bài học từ vòng lặp đề bài

Vòng lặp "tấn công → đổi parameter → tấn công lại" để lại năm bài học có thể dùng lại:

1. **Một biến duy nhất thay đổi thì kết luận mới là nhân quả.** Nếu đổi cả solver lẫn corpus giữa hai lần chạy, verdict `fixed_verified` chỉ là hai lần chạy độc lập. Giữ `attack_unchanged = true` là điều biến hai lần chạy thành bằng chứng.

2. **Giữ thất bại.** Sweep của Track E giữ cả các cấu hình có tỉ lệ 0,0 (`failures_kept = true`); nếu xoá chúng, đường cong tỉ lệ thành công sẽ trông đẹp hơn thực tế và người đọc không biết ngưỡng nằm ở đâu.

3. **Tách các mức kết luận.** "Không phát hiện" và "không khôi phục được khoá" là hai phát biểu khác nhau. Gộp chúng lại sẽ che mất sự khác biệt giữa "phương pháp chưa đủ nhạy" và "khoá còn an toàn".

4. **Kết quả null cần hai thứ đi kèm**: giới hạn nhạy của phép đo, và một âm tính đối chứng chứng minh pipeline còn hoạt động. Trong đồ án này, target tổng hợp `ct` cho chênh 0 ns với giới hạn nhạy 40 ns, và âm tính đối chứng P-256 cho thấy cùng pipeline vẫn phát hiện được chênh 248 662 ns trên implementation không constant-time.

5. **Con số phải truy được tới artifact, và thiếu con số thì ghi thiếu.** Quy ước `<!-- PENDING:... -->` của báo cáo này không phải thủ tục hình thức: nó là cách duy nhất để một bản thảo không biến một giả định thành một kết quả. Danh sách đầy đủ nằm ở phụ lục 10.2.

Một bài học thực hành nhỏ hơn nhưng không kém phần quan trọng: **tái sinh corpus thì phải tái sinh báo cáo**. Bảng số trong báo cáo được sinh từ artifact đã commit, nên một lần chạy lại `lab.corpus.registry` mà không chạy lại `lab.reporting.thesis` sẽ để lại một báo cáo mô tả một corpus không còn tồn tại.

### 9.4 Hướng mở rộng

Các hướng mở rộng được sắp theo mức độ mở khoá nghiệm thu, không theo độ hấp dẫn:

1. **Phép đo trên host Linux x86_64 có ghim nhân và tắt turbo.** Đây là hạng mục duy nhất còn chặn Q4 và Q5 ở mức "đạt". Nó đòi hỏi một host đo khác, không phải thêm mã.
2. **Đối chiếu độc lập bảng hồ sơ lattice của Track E** bằng một công cụ ngoài (ví dụ SageMath), và mở rộng sweep `N` đủ seed để CI của `N = 68` và `N = 72` không còn chồng nhau.
3. **Mở rộng tập bậc nhỏ trên P-256** cho tới khi tích các bậc ≥ `n`, để định lượng chi phí truy vấn của một lần khôi phục đầy đủ ở quy mô đường cong chuẩn (hiện mới phủ 84,118 bit).
4. **Sandbox thật cho solver**: container hoặc user riêng, để ranh giới giữa solver và ground truth không còn là quy ước trong cùng tiến trình.
5. **Hạng mục CVE còn mở**: đo witness off-subgroup trên binary pyca (SECT); hồ sơ OpenPGP.js đã có bản dựng và oracle residue từ đợt 14 (mục 6.5), phần còn lại của nó là ghép CRT tới khi tích các bậc đủ lớn.
6. **Đưa `make cycle`, `make report` và `make dashboard` vào CI**, dựng stack thật cho cả bốn hồ sơ lỗi, và ghim image theo digest thay vì theo tag.
7. **Mở rộng D8 với đường tấn công khôi phục trạng thái bộ sinh** (ví dụ MT19937), tách khỏi bài toán thiên lệch nonce hiện có.

### 9.5 Lời kết

Đồ án này không tuyên bố đã phá một đường cong chuẩn hay một sản phẩm thật. Nó tuyên bố một điều hẹp hơn và kiểm chứng được: trong một phòng thí nghiệm đóng, bốn lớp thất bại triển khai ECC — kiểm tra điểm, sinh nonce, thời gian thực thi và chính sách xác minh — có thể được tái lập, đo trước và sau khi vá trên cùng một ngân sách, và sự khác biệt trước/sau có thể được quy về **một** tệp tham số. Ở đó, những gì còn thiếu được ghi bằng marker thay vì được lấp bằng ước lượng; và những gì đã đo được đều dẫn tới một artifact mà người đọc có thể tự kiểm tra.

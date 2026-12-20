### 4.0 Cách đọc các bảng số ở đầu chương

Chương này mô tả bốn track tấn công D/E/F/G. Trước khi đi vào chi tiết, cần đọc đúng ba bảng được sinh ngay dưới đây.

Bảng **tổng hợp run theo track** đếm số run có trong `evidence/run-index.json` — phép chiếu đã commit của `runs/**/manifest.json` mà `evidence/extract_evidence.py` ghi — kèm phân bố theo trạng thái. Bộ tổng hợp chỉ trích các trường trong danh sách cho phép của manifest (`run_id`, `track`, `profile`, `status`, `outcome`, `sample_count`, `controls`, `created_at`, `source_type`, `curve`, `build`, `attack_succeeded`) và **không** bao giờ đưa payload quan sát thô ra báo cáo, nên không khóa bí mật nào có thể lộ qua đường này. Các run có trạng thái thất bại hoặc hết thời gian cũng được liệt kê, không bị ẩn. Cần lưu ý rằng `runs/` bị `.gitignore` và báo cáo không đọc trực tiếp nó: bảng này phản ánh bộ bằng chứng đi kèm repo, nên tái sinh được từ một bản clone sạch.

Bảng **vòng lặp đề bài** (mục 4.0.1) liệt kê các run `cycle` với verdict của chúng. Bảng này được bàn ở mục 4.5.

Bảng **so sánh với mốc công bố** (mục 4.0.2) đặt các con số đã công bố (PuTTY, Minerva, TPM-FAIL) cạnh những gì đồ án có, và nói rõ trường hợp nào so sánh được, trường hợp nào không. Bảng này được bàn ở mục 4.6.

### 4.1 Track D — invalid-curve và small-subgroup trên receiver ECDH

#### 4.1.1 Mô hình oracle

Track D được thiết kế quanh một oracle tương tác, theo ADR 0007. Receiver giữ một khoá tĩnh `d`; kẻ tấn công gửi một điểm `P` bất kỳ và một giá trị đoán `a`; receiver tính `S = d·P` và chỉ trả lời **một bit**: giá trị đoán có khớp với `S` hay không. Receiver không bao giờ trả về `d·P`, không trả về `d mod r`, và khoá không bao giờ rời khỏi tiến trình broker.

Cấu trúc thực thi phản ánh đúng mô hình đó: broker dựng oracle từ thư mục ground truth, khởi chạy solver như một tiến trình con với môi trường đã bị tẩy (chỉ còn `PATH`, `PYTHONPATH`, `PYTHONHASHSEED`), và giao tiếp qua hai pipe kế thừa. Solver chỉ nhận được `{"accept": bool}`. Broker đếm số truy vấn, ép hạn mức truy vấn và hạn mức thời gian, đồng thời ghi transcript `(point, guess, accept)` vào `oracle_transcript.jsonl` — tệp này được loại khỏi digest chống can thiệp vì nó là log, không phải input.

Một chi tiết tinh tế của mô hình: khoá được tính từ **toàn bộ điểm** `(x, y)`, nên với một điểm bậc `r`, đúng một giá trị `a ≡ d (mod r)` được chấp nhận, không có sự mơ hồ dấu `±`. Biến thể chỉ dùng toạ độ `x` được dựng riêng để tạo ra sự mơ hồ `±d`, nhằm kiểm tra rằng solver báo kết quả từng phần thay vì đoán bừa.

#### 4.1.2 Cấu hình thí nghiệm

Đường cong target là `y² = x³ + 2x + 54` trên `F_65519`, có bậc nguyên tố `65357` và hệ số `h = 1` — tức là một đường cong "hình dáng P-256" (bậc nguyên tố, cofactor 1) nhưng đủ nhỏ để đếm điểm và khôi phục đồng dư chạy trong một tiến trình. Điểm sinh là `(4, 34290)`.

Hai đường cong "lỗi" cùng `p` và cùng `a` nhưng khác `b` được dùng làm nguồn điểm bậc nhỏ:

- `b = 1` cho nhóm bậc `65268 = 2²·3²·7²·37`, cung cấp các số nguyên tố nhỏ `3, 7, 37`;
- `b = 6` cho nhóm bậc `65296 = 2⁴·7·11·53`, cung cấp các số nguyên tố nhỏ `11, 53`.

Tổng bậc của năm điểm bậc nhỏ là `3 + 7 + 11 + 37 + 53 = 111`, và đó chính xác là số truy vấn oracle mà một lần tấn công đầy đủ cần. Tích của chúng là `452991`, lớn hơn bậc `65357` của đường cong target, nên CRT ghim `d` duy nhất trong khoảng `[0, n)`. Đây là một ca "đủ dữ liệu"; solver được viết để xử lý cả ca không đủ: nó chỉ ghép CRT trên các số nguyên tố có **đúng một** residue được chấp nhận, báo `d = null` kèm các residue khi độ phủ không đủ hoặc khi một số nguyên tố mơ hồ, và **không bao giờ đoán** một residue mơ hồ.

Corpus D4 (`data/public-corpus/D4/points.json`) gồm mười điểm: hai điểm hợp lệ (điểm sinh và một điểm khác trên đường cong target), điểm vô cực, một điểm ngoài miền toạ độ, một điểm off-curve (nằm trên đường cong khác nhưng bậc lớn), và năm điểm small-subgroup (ba điểm trên `b = 1` với bậc 3, 7, 37; hai điểm trên `b = 6` với bậc 11, 53). Mỗi điểm mang ba nhãn song song — kết quả của bộ kiểm tra tham chiếu (`validator_result`), kết quả ở mức giao thức (`protocol_result`) và hành vi của target lỗi (`vulnerable_behavior`) — cùng các trường mô tả (`expected`, `on_curve`, `subgroup_class`, `coordinate_range`, `curve_b`, `provenance`). Corpus **không** chứa cột hành vi của bản vá: việc bản vá từ chối đúng các điểm xấu mà vẫn chấp nhận điểm hợp lệ được kiểm bằng bộ test của oracle (`test_track_d_oracle.py`), không phải bằng một nhãn trong file dữ liệu. Nhờ cách tách này, một bản vá "từ chối quá tay" (chặn cả điểm hợp lệ) sẽ bị phát hiện bởi kiểm soát hồi quy chứ không bị che bởi dữ liệu.

#### 4.1.3 Kết quả đo

Cùng một input, cùng một ngân sách, cùng `111` truy vấn oracle:

| Receiver | Truy vấn oracle | Residue khôi phục được | Kết quả (evaluator) |
|---|---|---|---|
| Bản lỗi (không kiểm tra điểm) | 111 | 5 trên 5 | **recovered** — evaluator xác nhận `d·G = Q` và fingerprint |
| Bản vá (kiểm tra điểm nằm trên đường cong và nhóm con trước khi tính `d·P`) | 111 | 0 trên 5 | **not_recovered** — mọi điểm không hợp lệ bị từ chối, không residue nào rò |

Evaluator là độc lập: nó đọc `Q` từ bản ghi của target trong thư mục ground truth, xác minh `d·G = Q`, và khớp fingerprint khoá. Lời khai của solver không bao giờ được tin một mình.

Một điểm kiểm soát quan trọng khác là **kiểm soát hồi quy**: bản vá vẫn chấp nhận các điểm hợp lệ, tức là đường ECDH trung thực vẫn chạy. Nếu không có kiểm soát này, một bản vá "từ chối tất cả" sẽ trông giống như một bản vá thành công.

#### 4.1.4 Tác động và giới hạn

Tác động của Track D được ghi rõ trong kết quả thí nghiệm: `breaks = confidentiality_envelope`, `not = wallet_authorization`. Một khoá ECDH tĩnh của receiver bị khôi phục cho phép kẻ tấn công tính lại bí mật chung ECDH-ES và **giải mã các envelope JWE** gửi tới khoá đó — tức phá tính bí mật của kênh gửi đơn hàng. Nó **không** tiết lộ khoá ký của ví, nên không thể giả mạo một đơn hàng EIP-712 hay chuyển tiền; quyền uỷ quyền không bị ảnh hưởng. Sự tách bạch này không phải là một cách nói giảm nhẹ, mà là một phát biểu có kiểm chứng trong mã so sánh trước/sau.

Giới hạn của Track D nằm ở hai phía. Thứ nhất, đường cong target của vòng lặp chính là toy; kết quả minh hoạ cơ chế, không tự ngoại suy sang P-256 hay SECT (ADR 0007 ghi rõ điều này). Thứ hai — và đây là hạng mục mà đánh giá độc lập nêu — phép ghép CRT phải được chạy trên một receiver **P-256 thật**. Ngày 19/12/2026 nhánh đó đã chạy lại (ADR 0014; `lab/track_d/p256_receiver.py`, `p256_points.py`, `solver/solve_d_p256.py`; đo tại `runs/track-d/20261219T033549Z/p256_crt.json`): các điểm bậc nguyên tố **thật** trên các đường cong invalid cùng trường `p` và cùng `a = -3` (số bậc và số truy vấn ghi ở dòng nguồn của bảng dưới đây), solver là subprocess chỉ nhận `{"accept": bool}`.

{{P256_CRT_TABLE}}

Cả ba run đều `status = completed`, `outcome = not_recovered`, `d = null`: tích 19 bậc nhỏ là `M ≈ 2^84,118` ≪ `n ≈ 2^256`, nên còn ≈ 2^171,882 ứng viên và khôi phục đầy đủ đòi hỏi modulus ≥ `n`. Ở bản x-only, 18 bậc lẻ cho đúng tập `{d mod r, −d mod r}` — solver **không đoán**; bản vá chặn hoàn toàn — 0 residue, 19/19 bậc bị từ chối **trước** phép nhân vô hướng (`scalar_ops = 0` trong `P256EcdhOracle.metrics()`, có test khoá lại) — nhưng vẫn nhận điểm hợp lệ trên P-256. Số đo đã được kiểm lại độc lập với khoá thật của từng run: mọi hit của bản full-point đúng bằng `d mod r`, và `d mod M` khớp giá trị CRT trong artifact. Đây **không** phải bằng chứng phá được P-256, và receiver là mô hình do repo tự viết (không phải thư viện sản phẩm hay `services/backend` chạy thật). Artifact `p256_crt.json` chứa `d mod M` mà kẻ tấn công thu được nên **không** được sao chép vào `evidence/`; nó nằm trong `runs/` (bị `.gitignore`). Bảng trên được sinh từ `p256_crt_summary.json` — bản tóm tắt đã biên tập mà `evidence/extract_evidence.py` lấy theo danh sách trường cho phép (không giữ residue nào), nên một bản clone sạch tái dựng được bảng này; khi `evidence/` chưa có bản tóm tắt thì generator in dòng báo thiếu thay vì in số. Số liệu chi tiết hơn nằm ở `docs/experiments/track-d.md` §D06. Cache điểm bậc nhỏ `lab/track_d/p256_small_order_points.json` được commit kèm vì dò lại rất đắt (đa thức chia bậc lớn trên từng bậc; đo lại 19/12/2026: 1831,6 s, và bản dò lại khớp từng byte với cache đã commit — log `docs/report/verification/p256-cache-search-2026-12-19.txt`). Muốn phủ đủ 256 bit thì tích các bậc nhỏ phải ≥ `n`, tức cần thêm rất nhiều bậc nữa (mỗi bậc thêm là thêm truy vấn và thêm thời gian dò điểm); kết luận "cơ chế hoạt động" vì vậy không kéo theo kết luận "khai thác được trong thực tế".

#### 4.1.5 Ngân sách truy vấn: tỉ lệ thành công theo Q

Sweep Q trả lời câu hỏi "cần bao nhiêu truy vấn oracle thì cuộc tấn công thành công". Lưới được chốt **trước khi chạy** (`run_d.Q_GRID = [20, 40, 60, 80, 100, 111, 140, 200]`, bao quanh con số 111 mà một lần tấn công đầy đủ cần) chứ không tinh chỉnh sau khi thấy kết quả. Mỗi trial chạy bản lỗi `D_missing_validation` với đúng `Q` truy vấn và ngân sách thời gian 120 s; bản vá không được đo ở đây vì nó không bao giờ khôi phục được khoá. Các run từng trial là scratch (`runtime/d-sweep-q`, bị xoá sau khi chạy) vì chúng chứa scalar thu được; chỉ bảng tổng hợp `sweep_q.json` là bằng chứng.

{{TRACK_D_Q_SWEEP}}

Hình `figures/track-d-success-vs-q.png` vẽ đúng dữ liệu của bảng trên. Cần đọc bảng đúng phạm vi của nó: mỗi ô chỉ có mười trial, nên một ô 0/10 hay 10/10 vẫn mang khoảng tin cậy rộng, và kết luận chỉ được phép phát biểu ở mức khoảng chuyển tiếp mà ghi chú sinh kèm bảng nêu ra.

### 4.2 Track E — rò rỉ nonce ECDSA và bài toán Hidden Number Problem

#### 4.2.1 Mô hình rò rỉ và cách diễn giải băm

Năm mô hình rò rỉ được phân biệt trong taxonomy của track: `msb_zero` (các bit cao nhất của `k` bằng 0), `msb_known` (các bit cao bằng một giá trị đã biết), `lsb_known` (các bit thấp đã biết), `window` (biết cả hai đầu) và `linear` (`k₁ = A·k₀ + C` với `A, C` đã biết). Mô hình `msb_zero` được chọn đầu tiên vì nó tương ứng trực tiếp với lỗi của PuTTY; mô hình tái sử dụng nonce thuộc về baseline C (công thức đóng), không phải lattice.

Đề bài (bản Revised, mục 7) nêu hai con đường khác nhau dẫn tới `k` thiên lệch: CVE-2024-31497 (PuTTY, nonce P-521 thiên lệch) và CVE-2024-1544 (wolfSSL, nonce thiên lệch do kênh phụ lộ luồng điều khiển — mô tả ở nguồn [13] của mục 19). Đồ án chỉ tái hiện lớp lỗi của PuTTY (mục 4.2.3–4.2.5 và mục 6.3.2); CVE-2024-1544 **không** được dựng, đo hay tái hiện ở đây; nó chỉ được nhắc tới ở mục này và trong bảng nguồn ở mục 10.7.

Hai quy ước cần được ghi lại vì chúng quyết định tính đúng của toàn bộ chuỗi tính toán: giá trị băm `z` là `SHA-256(msg)` cắt còn `bitlen(n)` bit cao nhất (đúng quy tắc leftmost-bits của ECDSA), và scalar được mã hoá big-endian modulo `n`.

Sự tách biệt giữa các đường cong là một nguyên tắc thiết kế, không phải chi tiết kỹ thuật: ví của ứng dụng ký bằng **secp256k1**, còn lỗ hổng lịch sử của PuTTY là một tập dữ liệu **P-521** riêng biệt. Một khoá P-521 khôi phục được không bao giờ được dùng để ký một đơn hàng EVM. Mỗi tập dữ liệu được gắn đúng một mô hình rò rỉ, và chúng không dùng chung một phép nhúng.

#### 4.2.2 Solver, evaluator và điều kiện "recovered"

Solver xây dựng lattice theo Boneh–Venkatesan / Howgrave-Graham–Smart với **Kannan embedding**, nhân toạ độ với `n` để giữ nguyên số nguyên, số chiều `m + 2` cho `m` chữ ký, và rút gọn bằng **LLL** (fpylll 0.6.4). BKZ đã bị loại bỏ ở Track E+ (xem mục 4.2.4). Solver báo cáo số chiều lattice và số bit của biên.

Evaluator của Track E là độc lập và khắt khe hơn mức "khớp khoá": nó xác minh `d·G = Q` với `Q` lấy từ ground truth, khớp fingerprint khoá, **và** ký một thông điệp holdout mới bằng khoá ứng viên rồi kiểm tra chữ ký đó xác minh được dưới `Q`. Nhờ vậy, một ứng viên chỉ khớp với các chữ ký dùng để huấn luyện sẽ không thể vượt qua.

#### 4.2.3 Sweep E05: tỉ lệ thành công theo độ thiên lệch và số chữ ký

Lưới tham số được **chốt trước** trong `run_e.GRID`, chạy trên 10 seed, và mọi trial — kể cả thất bại và cấu hình quá ít chữ ký — đều được giữ lại. Tỉ lệ thành công đi kèm khoảng tin cậy Wilson 95%. Kết quả:

| Mô hình | Đường cong | Tham số (rò / N) | Tỉ lệ | CI 95% |
|---|---|---|---|---|
| `msb_zero` | toy32 | 8 bit cao bằng 0, 6 chữ ký | 1,00 | [0,72; 1,00] |
| `msb_zero` | toy32 | 8 bit cao bằng 0, **4 chữ ký** (quá ít) | 0,00 | [0,00; 0,28] |
| `msb_zero` | toy32 | 6 bit cao bằng 0, 8 chữ ký | 1,00 | [0,72; 1,00] |
| `msb_known` | secp256k1 | **8 bit biết** (248 bit ẩn), 24 chữ ký | 0,00 | [0,00; 0,28] |
| `msb_known` | secp256k1 | **8 bit biết** (248 bit ẩn), 40 chữ ký | 1,00 | [0,72; 1,00] |
| `lsb_known` | secp256k1 | **8 bit biết** (248 bit ẩn), 24 chữ ký | 0,00 | [0,00; 0,28] |
| `lsb_known` | secp256k1 | **8 bit biết** (248 bit ẩn), 40 chữ ký | 1,00 | [0,72; 1,00] |

Ba điều cần được nói rõ khi đọc bảng này.

Thứ nhất, "8 bit biết" nghĩa là 8 bit nonce **đã biết**, tức còn 248 trên 256 bit ẩn — không phải 248 bit biết. Với 24 chữ ký, tổng thông tin rò là 192 bit, nhỏ hơn 256 bit nên không đủ; với 40 chữ ký, tổng là 320 bit, vượt ngưỡng. Cấu hình 24 chữ ký được giữ lại như một **control âm** và thất bại đúng như mong đợi.

Thứ hai, cấu hình toy32 với 4 chữ ký và 8 bit rò cũng là control âm: 4 chữ ký cho 32 bit rò trên một khoá 32 bit, dưới ngưỡng lý thuyết, nên không khôi phục được. Việc giữ lại cấu hình thất bại này là để tỉ lệ thành công không bị chọn lọc.

Thứ ba, khoảng tin cậy Wilson với 10 seed rất rộng: `10/10` chỉ cho phép khẳng định tỉ lệ thật cao hơn 0,72, và `0/10` không cho phép khẳng định tỉ lệ thật thấp hơn 0,28. Bảng không nên được đọc như một phát biểu "100% thành công".

Một thí nghiệm tiền đề (pilot) trên secp256k1 đã được thực hiện trước đó và được ghi rõ là **pilot, không phải kết quả E05**: với 8 bit thiên lệch, số chữ ký tối thiểu đạt ở `m = 40` (5/5 seed, 0,20 s); với 6 bit, ở `m = 56` (4/5 seed, 0,54 s); với 4 bit thiên lệch, chưa đạt được ngay cả ở `m = 88`. Control âm của pilot là 20 chữ ký × 8 bit (160 bit thông tin < 256), trả về `None` như mong đợi.

#### 4.2.4 Track E+: recentering và các mô hình rò rỉ mở rộng

Bước tiến quan trọng nhất của Track E+ là **recentering**. Thay vì ràng buộc `0 ≤ kᵢ < B`, ta dùng `kᵢ − B/2 ∈ [−B/2, B/2)`, tức dịch tâm khoảng về 0, thu nhỏ bán kính mục tiêu đi một nửa — tương đương thêm khoảng một bit bias. Trên thực nghiệm, điều này đủ để **LLL đơn thuần** giải được các ca biên: với P-521 và độ thiên lệch 9 bit, 75–80 chữ ký cho phép khôi phục khoá trong khoảng 2–6 giây, trong khi trước đó LLL không recenter thất bại và BKZ chạy hơn 16 phút vẫn không xong. Ngoài ra, fpylll BKZ còn gây lỗi phân đoạn bộ nhớ trên lattice có modulus lớn (256/521 bit), nên BKZ bị loại bỏ hẳn.

Các mô hình `msb_known`, `lsb_known` và `window` được đưa về cùng một phép biến đổi cửa sổ và giải bằng một solver tổng quát `recover_hnp`. Riêng mô hình `linear` được tách ra và gắn nhãn rõ ràng là **đại số, không phải lattice**: chỉ cần hai chữ ký, `d = (A·a₀ + C − a₁)·(t₁ − A·t₀)⁻¹`. Mọi lời giải đều được xác minh `d·G = Q` trước khi trả về.

Với trường hợp PuTTY trên P-521 (CVE-2024-31497), recentering đã nâng chất lượng bằng chứng: khoá P-521 **thật** trên đường cong thật nay được khôi phục (`p521_recovered = true`, 80 chữ ký, lattice số chiều 82, LLL, có recentering). Tuy nhiên trạng thái của hồ sơ vẫn là `partially_reproduced`, vì các chữ ký là synthetic — đồ án tự tạo độ thiên lệch, không dựng binary PuTTY. Đây là một quyết định trung thực được ghi ở ADR 0012: nâng chất lượng bằng chứng, không đổi trạng thái.

Corpus D8 (`data/public-corpus/D8/`, nhãn `ctf-style`) hiện gồm chín instance. Bốn instance gốc do `lab/track_e/ctf_corpus.py` sinh: `msb_known` và `lsb_known` trên secp256k1 với 8 bit biết và 48 chữ ký, `window` với 14 chữ ký, và `linear` với 2 chữ ký. Năm instance còn lại do `lab/corpus/d8_low_entropy.py` sinh trong phiên 18/12/2026, cùng đường cong secp256k1 và cùng quy ước `h/r/s` dạng chuỗi thập phân:

| Instance | Mô hình | Chữ ký | `nonce_bits` | Kỳ vọng |
|---|---|---|---|---|
| `prng_lcg_public` | nonce là **trạng thái 64 bit** của một LCG có tham số công khai (`A`, `C`, `2^64`) | 12 | 64 | thu hồi được |
| `prng_mt19937` | nonce là **một từ 32 bit** của MT19937 | 8 | 32 | thu hồi được |
| `truncated_nonce` | nonce bị cắt còn **32 bit thấp** | 8 | 32 | thu hồi được |
| `prng_mt19937_full_width` | PRNG yếu (MT19937) nhưng đầu ra **đủ 256 bit** | 12 | 256 | **không** thu hồi |
| `csprng_rfc6979` | nonce RFC 6979 (HMAC_DRBG) — bản cài đặt đúng | 12 | 256 | **không** thu hồi |

Điểm đáng chú ý của bộ bổ sung này là **nguyên nhân gốc khác nhau nhưng mô hình HNP thì giống nhau**: cả ba instance dương đều quy về `0 ≤ kᵢ < 2^w`, tức `bitlen(n) − w` bit cao bằng 0, đúng bài toán mà `recover_msb_known` (LLL, có recentering) giải được — không có solver mới nào được viết. Ba instance dương được kiểm chứng bằng `d·G = Q` với lattice số chiều 14 (LCG 64 bit, `known_bits = 192`) và 10 (hai instance 32 bit, `known_bits = 224`).

Hai **đối chứng âm** trả lời câu hỏi "PRNG yếu thôi thì có đủ không?": không. `prng_mt19937_full_width` dùng đúng bộ sinh yếu đó nhưng đầu ra đủ 256 bit, và `csprng_rfc6979` là bản cài đặt đúng; cả hai đều không thu hồi được khóa, kể cả khi solver được cho một bound sai (32 bit). Việc khôi phục **trạng thái** của MT19937 là một đường tấn công khác và **không** được tuyên bố ở đây.

Mọi instance chỉ công bố khoá công khai `Q`, các chữ ký, tham số rò rỉ và mô tả công khai của bộ sinh; **không** chứa `d`, nonce hay seed sinh dữ liệu. Bộ test `lab/tests/test_corpus_d8.py` tái sinh ground truth trong bộ nhớ rồi khẳng định không giá trị nào trong file trùng với `d`, với bất kỳ nonce nào, hay với seed.

#### 4.2.5 Bản vá, tác động và những gì chưa làm

Khi bộ ký được thay bằng nonce tất định theo kiểu RFC 6979 (entropy đầy đủ) và kẻ tấn công vẫn giả định độ thiên lệch 8 bit, lattice được xây trên một biên sai và việc khôi phục **thất bại trong ngân sách** (`no_recovery_in_budget`). Kết quả này được ghi nhận như một **giới hạn ngân sách**, không phải như "khoá đã được cứu": việc vá nonce chỉ chặn rò rỉ tương lai, còn khoá đã bị lộ bởi các chữ ký thiên lệch trong quá khứ vẫn bị lộ (`old_key_still_exposed = True`).

Tác động của Track E được chứng minh ở mức mật mã: một khoá secp256k1 **thật sự được khôi phục** qua lattice HNP được nạp vào `eth_account` và dùng để ký một đơn hàng EIP-712 holdout chuyển tiền tới một người nhận do kẻ tấn công chọn; bộ xác minh nghiêm ngặt của Router khôi phục đúng owner từ chữ ký, nên đơn hàng **sẽ được chấp nhận**. Điều này cho thấy rò rỉ nonce trên chính đường cong của ví là một sự xâm nhập toàn diện — khác hẳn Track D, vốn chỉ phá tính bí mật của envelope. Phần thực thi on-chain và thay đổi số dư phụ thuộc vào tích hợp ứng dụng web và được gắn nhãn `integration_incomplete`; chỉ khoá secp256k1 thật sự khôi phục được mới được dùng, không bao giờ dùng khoá P-521.

Hai hạng mục từng được ghi là "chưa làm" ở Track E nay đều đã có số đo. **Sweep theo số chữ ký `N` đã chạy lại ngày 19/12/2026** trên P-521 với `zero_msb_bits = 9`, 10 seed cho mỗi `N ∈ {24, 32, 40, 48, 56, 60, 64, 68, 72, 76, 80}` (artifact `runs/track-e/20261219T034636Z/sweep_n.json`, bản đã biên tập nằm trong `evidence/`): tỉ lệ thu hồi khoá bằng 0/10 ở mọi `N ≤ 64` (CI Wilson 95 % `[0; 0,2775]`), 1/10 ở `N = 68` (`[0,0179; 0,4042]`), 7/10 ở `N = 72` (`[0,3968; 0,8922]`) và 10/10 ở `N = 76` cùng `N = 80` (`[0,7225; 1,0]`). Vùng chuyển tiếp vì vậy nằm giữa `N = 64` và `N = 76`: **cùng cỡ** với mốc ~60 chữ ký mà đề bài trích dẫn, nhưng **không đồng nhất** với nó — mốc công bố thuộc một bộ ký/độ thiên lệch khác, còn đây là P-521 với 9 bit cao bằng 0, nên chỉ so sánh được về cỡ độ. Hình `track-e-success-vs-n.png` do `lab/reporting/charts.py` sinh từ đúng `sweep_n.json` mới nhất (trước đây generator giữ caption mà không có hình).

**Hồ sơ lattice theo mô hình rò rỉ** cũng đã đo lại ngày 19/12/2026 (`python -m lab.track_e.experiments.lattice_profile` → `runs/track-e/20261219T034702Z/lattice_profile.json`, bản đã biên tập trong `evidence/`). Mỗi dòng là **một lần giải thật** trên chữ ký synthetic do chính bộ ký của lab sinh; người giải chỉ nhận `(t, a, B)` suy ra từ chữ ký công khai và `Q`, và candidate chỉ được nhận sau khi tự xác minh `d·G = Q`. Thời gian là wall-clock của `recover_hnp` (dựng lattice + LLL + xác minh trên đường cong), đo trong image `ecclab/lab` trên host aarch64. **Cả bảng dưới đây** do `lab/reporting/thesis.py` (hàm `_lattice_profile_table`) sinh từ `evidence/track-e/20261219T034702Z/lattice_profile.json`, kể cả cách chia cửa sổ trong cột mô hình rò rỉ lấy từ trường `leak_params` của chính artifact (ví dụ `{"high_bits": 4, "low_bits": 4}` cho `window`), nên không ô nào còn là chú thích gõ tay:

{{LATTICE_PROFILE_TABLE}}

Hai đại lượng `δ` trong bảng **không cùng nghĩa** và được ghi tách bạch. `δ` (LLL) là *tham số thuật toán*: hệ số Lovász mà `LLL.reduction` của fpylll dùng, đọc từ `LLL.DEFAULT_DELTA` chứ không gõ tay. `δ` đo là *hệ số Hermite gốc của cơ sở sau rút gọn*, tính theo định nghĩa `‖b‖ = δ^dim · det(L)^(1/dim)` với `det(L) = n^(2m+1)·beff²` (công thức này được kiểm bằng định thức tính đúng bằng phép khử Bareiss trên đường cong toy). Ở các ca thu hồi được, vector cơ sở ngắn nhất **không phải** vector khoá mà là vector cấu trúc `±n·beff·e_m` (sinh từ hệ số `d = n`, `e = 0`; có test khoá lại), nên `δ` đo mô tả *cấu trúc lattice* chứ không phải chất lượng LLL, và không so sánh được với con số ~1,02 quen thuộc của lattice ngẫu nhiên. Cột `‖hàng khoá‖` và `δ` hàng khoá mới cho biết vector khoá nằm thấp hơn `det(L)^(1/dim)` bao nhiêu. Dòng cuối là ca **thất bại có chủ đích** (20 chữ ký cho độ thiên lệch 4 bit): không có candidate nào được xác minh, các trường khoá để `null` chứ không điền 0, và `δ` đo được 1,0003 — bảng vì vậy không chỉ gồm các ca đẹp. Điều còn thiếu ở bảng này là đối chiếu độc lập cho chính thời gian, số chiều và `δ` (ví dụ bằng SageMath); các con số trên đều từ `fpylll` và bộ ký của lab. Phép đối chiếu bằng công cụ ngoài ở mục 10.10 chỉ kiểm ứng viên khoá, không đo lại các cột ấy.

#### 4.2.6 Ablation: thành phần nào của chuỗi tấn công quyết định kết quả?

Sweep ở mục 4.2.3 đổi **đầu vào** của cuộc tấn công (độ thiên lệch, số chữ ký) và giữ nguyên pipeline; các control âm đổi **dữ liệu**. Ablation hỏi câu ngược lại: giữ nguyên mọi đầu vào — cùng đường cong, cùng mô hình rò rỉ, cùng số chữ ký, cùng tập seed — rồi **gỡ đúng một thành phần** của chuỗi tấn công lattice và đo lại tỉ lệ thành công. Đây là mục *ablation* trong hàng "Statistics" của bảng phạm vi cao học (mục 14 của bản đề bài Revised) — mục duy nhất trong năm mục của hàng ấy mà đồ án chưa có trước đợt này.

{{ABLATION_TABLE}}

Đọc bảng theo ba nhóm. **Nhóm làm hỏng hẳn cuộc tấn công** (`no_cvp`, `no_lll`, `wrong_scale_dropped`): bỏ bước làm tròn Babai, bỏ bước rút gọn LLL, hoặc bỏ hẳn hằng số tỉ lệ `S` của lattice thì tỉ lệ thành công rơi về 0 trên 10 trial — cả ba bước đều là thành phần bắt buộc, không bước nào là trang trí. **Nhóm chỉ làm chậm** (`wrong_scale`): nhân đôi `S` không phá được cuộc tấn công, nên biến thể ấy được giữ lại trong bảng như một kết quả âm tính — thành phần đó *không* quyết định kết quả ở cấu hình này, và báo cáo không giấu chuyện đó. **Nhóm cho thấy ngưỡng của mô hình** (`wrong_bound`, `half_signatures`): giả định sai số bit đã biết, hoặc chỉ dùng một nửa số chữ ký, thì cuộc tấn công thất bại — nhất quán với ngưỡng mà sweep ở mục 4.2.3 đã đo.

Hai giới hạn của phép đo này cần nói rõ. Thứ nhất, biến thể `full` là dạng CVP của chuỗi tấn công (dựng lattice → LLL → Babai nearest-plane), **không** phải đường đi sản xuất vốn dùng nhúng Kannan; vì vậy bảng có thêm dòng đối chiếu chạy chính solver sản xuất trên cùng dữ liệu, và kết quả khớp. Thứ hai, cột thời gian là wall-clock của một lần chạy trên một host, nên chỉ đọc theo thứ bậc giữa các biến thể chứ không phải như một hằng số; mọi trial — kể cả thất bại — đều được giữ lại trong tệp kết quả, và tệp ấy tái lập được: chạy lại `python -m lab.track_e.ablation` cho cùng số trial, cùng số lần thu hồi và cùng khoảng tin cậy ở mọi biến thể (chỉ cột thời gian đổi).

#### 4.2.7 Bộ hồi quy CTF: sáu cấu hình rò rỉ của mục 8.2 bản đề xuất

Sweep ở mục 4.2.3 và ablation ở mục 4.2.6 đều đo trên dữ liệu do chính lab sinh. Bản đề xuất còn nêu sáu cấu hình rò rỉ lấy từ các writeup CTF đã công bố (mục 8.2 của `docs/spec/Proposal_Master_Topic14_ECC_Format_v2.docx`), và đợt này dựng chúng thành một bộ hồi quy cho solver: `ctf-benchmarks/` giữ đúng sáu tệp JSON — mỗi tệp ứng với một dòng của bảng 8.2, mang `leak_model`, `parameters`, `fidelity`, `expected` và `provenance` — còn `lab/track_e/ctf_benchmarks.py` sinh instance **tổng hợp** theo cùng cấu hình rò rỉ, gọi solver hiện có rồi tự xác minh ứng viên bằng `d·G == Q` thay vì tin lời khai của solver. Instance ghi ra đĩa chỉ chứa khoá công khai, chữ ký và các bit lộ; khoá riêng, nonce và seed sinh dữ liệu không được ghi.

Cả sáu cấu hình đều khôi phục được khoá và khớp `expected` đã ghi. Bộ test `lab/tests/test_ctf_benchmarks.py` chạy thật cả sáu ở nhóm `@pytest.mark.slow`, còn ở nhóm nhanh nó đối chiếu sáu tệp JSON với chính sáu dòng của bảng 8.2 đọc ra từ tệp `.docx`. Điều ấy chứng minh solver hiện có xử lý đúng **năm** dạng rò rỉ mà đề bài nêu tên (`window`, `msb_known`, `lsb_known`, `low_entropy` và một dạng đại số `linear`) trên **sáu** cấu hình — hai cấu hình (02 và 05) cùng dùng `msb_known`, nên sáu tệp chỉ mang năm giá trị `leak_model` khác nhau; nó **không** chứng minh rằng bất kỳ CVE nào được tái hiện, vì dữ liệu là tổng hợp và chỉ theo cấu hình rò rỉ của writeup.

Mức độ trung thực được ghi trong chính từng tệp. Ba cấu hình `faithful` (01, 02, 06) giữ đúng cấu hình rò rỉ mà mục 8.2 mô tả; ba cấu hình `approximation` (03, 04, 05) thay nguồn bit lộ hoặc quan hệ giữa các nonce bằng một mô hình đơn giản hơn, và lý do nằm trong `fidelity.reason` — cấu hình 03 giải bằng đại số chứ không phải lattice, cấu hình 04 hạ độ rộng nonce xuống dưới 128 bit để hai chữ ký đủ thông tin cho LLL, cấu hình 05 mô phỏng kênh bên bằng cách công bố bit cao của nonce thay cho power analysis thật. Riêng curve `secp160r1` của cấu hình 02 không có trong registry D1 nên được khai báo trong module theo tham số chuẩn SEC 2, và test kiểm bậc nguyên tố, điểm sinh cùng cofactor bằng 1. Bảng ánh xạ đầy đủ nằm ở `docs/experiments/ctf-benchmarks.md`; số đo của từng cấu hình nằm trong `expected` của tệp JSON tương ứng, nên báo cáo không chép lại con số thời gian vốn đổi theo máy.

### 4.3 Track F — kênh phụ thời gian

#### 4.3.1 Giới hạn host, nói trước

Đề bài yêu cầu một host **Linux x86_64** có ghim nhân và tắt turbo để đo trung thực mức ~300 ns của CVE. Host dùng ở đây là **Linux aarch64** (`Linux 7.0.0-1013-oracle`), bộ đếm thô `clock_gettime(CLOCK_MONOTONIC)` — **không phải** RDTSC (`timer_backend_is_rdtsc = false`) — với độ phân giải **đo được 40,00 ns** (trung vị của các bước tăng nhỏ nhất quan sát được, đo trong C), không ghim nhân, không kiểm soát turbo. Lý do được ghi nguyên văn trong `probe.json` và `environment.json`: *"Linux/aarch64: not Linux x86_64; timer resolution ~40.00 ns, no core pinning/turbo control"* ⇒ `host_suitable_for_cve_timing = false`.

Có hai đợt đo trong ngày 19/12/2026, và báo cáo phân biệt rõ vì chúng khác nhau về cả artifact lẫn mục đích. Đợt thứ nhất là **vòng lặp đề bài** (`make cycle TRACK=F`: `evidence/cycles/F-20261219T033134Z/` cùng hai run phía), đo 400 vết trên probe tổng hợp. Đợt thứ hai là lần đo bằng chứng đầy đủ (`lab.track_f.experiments.evidence_run`), mọi số đọc từ artifact `runs/track-f/20261219T034715Z/` (bản biên tập đi kèm repo: `evidence/track-f/20261219T034715Z/`) và được ghi lại trong `docs/experiments/track-f.md`; probe của pipeline lab biên dịch bằng `gcc (Debian 12.2.0-14+deb12u1) 12.2.0` trong container `ecclab/lab`, và một probe biên dịch bằng GCC 13.3.0 của chính host (chạy ngoài container) cho **cùng** backend và **cùng** độ phân giải 40,00 ns. Lượng tử hoá của bộ đếm lộ rõ trong dữ liệu: 400 vết, min 1960 ns, max 4000 ns, `gcd` 1 ns, và 399/400 giá trị là bội số của tick 40 ns (`fraction_multiples_of_tick = 0.9975`, `all_multiples_of_tick = false`, ghi dưới dạng **tỉ lệ đo được** chứ không giả định). Thư mục `runs/` bị `.gitignore`; phần commit là `evidence/` và tài liệu `track-f.md`.

Adapter OpenSSL của phép đo mức phát hiện chạy trên aarch64 với bộ đếm phần cứng `cntvct_el0` ở 25 MHz (40 ns mỗi tick). Không host nào đạt yêu cầu x86_64.

Vì vậy, đồ án làm ba việc tách biệt: (i) thiết lập **đầy đủ phương pháp** trên các control tổng hợp, (ii) chạy một **âm tính đối chứng trên số học P-256 thật** để chứng minh pipeline không mất nhạy, và (iii) báo cáo riêng một phép đo **mức phát hiện** trên cặp OpenSSL thật — với kết quả null. Đồ án **không** tuyên bố tái hiện trung thực một CVE hay khôi phục được khoá từ timing thật.

#### 4.3.2 Probe tổng hợp và hai control

Hai target tổng hợp được dựng trong `lab/track_f/probe/probe.c`: `vuln` (lượng công việc phụ thuộc vào bit bí mật thông qua một nhánh điều kiện) và `ct` (constant-time, cùng lượng công việc cho mọi bit). Probe đo thời gian bằng mã C, chỉ đo vùng target; ước lượng nhỏ nhất trên nhiều lần lặp bên trong được dùng để giảm nhiễu của bộ lập lịch, còn IO và ghi log nằm ngoài vùng đo. Đợt 19/12/2026 đo 400 vết mỗi target (`n = 200` mỗi lớp, `scale = 1000`, `trials = 50`); thứ tự lớp là phép trộn cân bằng sinh từ seed của bộ thu thập, nhưng `collection.json` không ghi giá trị seed (nó chỉ nằm trong thư mục truth riêng của run).

Bảng control (đợt 19/12/2026, `analysis.json` và `analysis_ct.json`):

| Control | Median bit = 0 | Median bit = 1 | Chênh lệch | So với độ phân giải |
|---|---|---|---|---|
| Dương (`vuln`) | 1960 ns | 3960 ns | **2000 ns** | 50 lần độ phân giải 40 ns → phát hiện được |
| Âm (`ct`) | 3960 ns | 3960 ns | **0 ns** | không tách |

Tín hiệu dương ở cỡ micro-giây, vượt xa độ phân giải của bộ đếm, chứng minh phương pháp đủ nhạy cho câu hỏi đặt ra. Đây là một **tín hiệu hiệu chuẩn tổng hợp**, không phải tái hiện CVE.

Vòng lặp trong `evidence/` (`evidence/track-f/20261219T033133Z/analysis.json`, cùng ngày) cho một con số hơi khác trên cùng target: median 2000 ns và 3960 ns, chênh 1960 ns (≈ 49 lần độ phân giải). Hai lần đo khác nhau một tick ở lớp bit = 0; báo cáo giữ cả hai và không chọn con số nào làm "số đúng".

#### 4.3.3 Thu thập và phân tích

Việc thu thập dùng thứ tự lớp **cân bằng, trộn tất định theo seed** (`order = interleaved`, `order_detail = "balanced classes shuffled deterministically from seed"`) để khử trôi chậm mà không tạo ra một mẫu luân phiên cố định, giữ lại **mọi** vết thô, và chốt quy tắc loại trừ (`ns ≤ 0`) trước khi chạy. Manifest ghi build, host, thời gian, nguồn và thứ tự đo.

Phân tích quyết định phát hiện bằng **cỡ hiệu ứng và khoảng tin cậy trước, p-value sau**. Kết quả của đợt 19/12/2026 (`n = 200` mẫu mỗi lớp, `scale = 1000`):

| Target | Cỡ hiệu ứng | CI của hiệu số median | Mann–Whitney p | Phát hiện |
|---|---|---|---|---|
| `vuln` | 2,0 | [2000; 2000] ns (loại 0) | 1,19·10⁻⁸² | **có** |
| `ct` | 0 | [0; 0] ns | 0,390 | **không** (giới hạn nhạy 40 ns) |

Kết quả null ở target `ct` được báo cáo kèm giới hạn nhạy: đồ án **không** kết luận "không có rò rỉ" từ `p > 0,05`. Vòng lặp trong `evidence/` cho cùng kết luận với số hơi khác — `vuln`: cỡ hiệu ứng 1,96, CI [1960; 1960] ns, p ≈ 9,6·10⁻⁷⁹; `ct`: p ≈ 0,36 — và báo cáo giữ cả hai lần đo.

**FP/FN trên tập holdout tách riêng.** Các chỉ số dưới đây **không phải in-sample**: `lab/track_f/holdout.py` chia theo thứ tự thu thập — nửa đầu là **train** (học ngưỡng), nửa sau là **holdout** (chấm điểm). Nhãn của nửa holdout không bao giờ được đưa cho bộ học ngưỡng (`holdout_labels_used_for_threshold = false`), và có test lật toàn bộ nhãn holdout để kiểm ngưỡng **không đổi** (`lab/tests/test_track_f_holdout.py`).

| Target | Chế độ ngưỡng | Ngưỡng | n train / holdout | Lớp ở holdout | FP | FN | Accuracy (CI 95 %) | Đạt ngưỡng 0,9 |
|---|---|---|---|---|---|---|---|---|
| `vuln` | không nhãn (2 cụm, chiều cố định) | 2960 ns | 200 / 200 | 103 / 97 | **0,0** | **0,0** | **1,0** ([0,981; 1,0]) | có |
| `vuln` | nhãn train (trung vị hai lớp) | 2960 ns | 200 / 200 | 103 / 97 | 0,0 | 0,0 | 1,0 | có |
| `ct` | không nhãn | 3940 ns | 200 / 200 | 103 / 97 | 0,981 | 0,010 | **0,49** ([0,422; 0,559]) | không |
| `ct` | nhãn train | 3960 ns | 200 / 200 | 103 / 97 | 0,981 | 0,010 | 0,49 | không |

Nguồn: `holdout.json`, `analysis.json`, `analysis_ct.json` của đợt 19/12/2026; các tệp này nằm trong `evidence/track-f/20261219T034715Z/` (bản biên tập đi kèm repo) và `runs/track-f/20261219T034715Z/` (bản gốc trên host đo); số liệu được ghi lại trong `docs/experiments/track-f.md`.

Bảng null của `ct` phải đọc đúng cách, nếu không sẽ bị hiểu ngược. Hai lớp của target hằng số-thời-gian có **cùng** median (3960 ns, CI [0; 0]) nên ngưỡng rơi vào đúng một cụm và bộ phân loại dự đoán bit 1 cho **197/200** vết của holdout (`tp = 96, fp = 101, tn = 2, fn = 1`) ⇒ FP ≈ 0,98, FN ≈ 0,01 và accuracy ≈ tỉ lệ lớp (0,49). Đó là **hành vi thoái hoá của một kênh không có tín hiệu**, không phải một cảnh báo giả: verdict phát hiện vẫn là `not_detected` và cổng HNP vẫn đóng. Ngược lại, ở `vuln` bộ phân loại đạt accuracy 1,0 với CI loại 0, nên ngưỡng 0,9 của cổng kiểm chứng được vượt qua. Các số in-sample trên nửa train (`0,0 / 0,0 / 1,0` ở `vuln`; `0,979 / 0,029 / 0,51` ở `ct`) chỉ được giữ để đối chiếu, không phải kết quả báo cáo.

#### 4.3.4 Nối timing vào HNP: cổng kiểm chứng

Để chứng minh rằng kênh thời gian thật sự dẫn tới khôi phục khoá — chứ không chỉ là một tín hiệu thống kê — đồ án nối toàn bộ chuỗi trên dữ liệu tổng hợp: mỗi chữ ký ECDSA được sinh với bit cao nhất của nonce bằng một bit lớp bí mật, và probe rò rỉ chính bit đó.

Bộ dịch (translator) hoạt động theo một cổng kiểm chứng nghiêm ngặt:

1. Ngưỡng phân lớp được fit **không nhãn**, bằng phân cụm một chiều trên nửa đầu của các vết.
2. Chiều của sự rò rỉ được cố định theo giả thuyết (chậm hơn ⇒ bit 1), không được suy từ nhãn.
3. Dự đoán phải khớp với bit thật trên một tập holdout với độ chính xác tối thiểu 0,9 thì mới được coi là rò rỉ `nonce_msb`.
4. Chỉ khi đó, các chữ ký được dự đoán có dải bit cao bằng 0 mới được đưa vào lattice HNP của Track E (`lab.track_e.recover_msb`), và khóa được khôi phục từ **chính các bit dự đoán từ timing** (`timing_threaded = true`).

Trên artifact 19/12/2026, cổng cho hai kết quả đối lập đúng như thiết kế: `vuln` ⇒ `quantity = nonce_msb`, `validated = true`, `holdout_accuracy = 1,0`, ngưỡng 2960 ns, 200 train / 200 holdout; `ct` ⇒ `unverified`, `validated = false`, `holdout_accuracy = 0,49` ⇒ cổng đóng.

Nếu rò rỉ không được xác minh, hoặc bị đảo chiều, cổng đóng lại và kết luận dừng ở `detection_only`. Các vết constant-time không dự đoán được sẽ trượt bước xác minh và ở lại trạng thái đóng. Toàn bộ chuỗi này là **tổng hợp**: tín hiệu thời gian là một nhánh điều kiện đã hiệu chuẩn, không phải kênh CVE thật.

#### 4.3.5 Âm tính đối chứng trên số học P-256 thật

Một kết quả null trên target tổng hợp `ct` luôn bị đặt câu hỏi: không thấy tín hiệu vì không có rò rỉ, hay vì pipeline mất nhạy? Đợt 19/12/2026 trả lời bằng một âm tính đối chứng trên **phép nhân vô hướng thật `k·G` trên P-256**, dùng chính pipeline đo đó.

Thiết lập: đường cong lấy từ `lab/common/curves.py::load_d1()`, nonce do pipeline chọn nên **bit lớp chính là MSB nonce**; vùng đo chỉ gồm phép nhân vô hướng, còn phần ghép `r`, `s` và hashing nằm ngoài vùng đo. Backend là libcrypto **OpenSSL 3.0.22** của container (không phải bản build CVE 3.0.15/3.0.16), với hai implementation:

- `ct` — `EC_POINT_mul` của OpenSSL, nhân vô hướng constant-time: implementation P-256 **đúng**.
- `nct` — double-and-add cổ điển dựng từ `EC_POINT_dbl`/`EC_POINT_add`, rẽ nhánh theo bit nonce: implementation **không** constant-time, chỉ dùng làm tham chiếu để chứng minh cùng pipeline vẫn phát hiện được chênh timing thật trên số học P-256.

Đo 200 vết mỗi ô (`n_per_class = 100`, `trials = 30`, `seed = 1`), cùng thứ tự lớp cân bằng trộn theo seed và cùng quy tắc loại trừ `ns ≤ 0`:

| Phân phối nonce | Backend | median lớp 0 / lớp 1 | chênh | CI chênh median | p | detected | Holdout: acc (CI 95 %) / FP / FN | Cổng |
|---|---|---|---|---|---|---|---|---|
| bit lớp = đúng MSB nonce (`zero_msb_bits = 1`) | `ct` | 107 200 / 107 200 ns | 0 ns | [−1,0; 1,0] | 0,786 | không (giới hạn nhạy 40 ns) | 0,51 ([0,413; 0,606]) / 0,694 / 0,294 | `unverified` |
| bit lớp = đúng MSB nonce | `nct` | 494 924 / 498 183,5 ns | 3 259,5 ns | [−180,0; 7 919,5] | 0,0109 | không (giới hạn nhạy 8 099,5 ns) | 0,54 ([0,443; 0,634]) / 0,551 / 0,373 | `unverified` |
| lớp 0 = nonce có 128 bit đỉnh bằng 0 | `ct` | 107 200 / 107 200 ns | 0 ns | [0,0; 20,5] | 0,0553 | không (giới hạn nhạy 40 ns) | 0,54 ([0,443; 0,634]) / 0,592 / 0,333 | `unverified` |
| lớp 0 = nonce có 128 bit đỉnh bằng 0 | `nct` | 247 501 / 496 163 ns | 248 662 ns | [245 462,5; 252 961,0] | 2,56·10⁻³⁴ | **có** | 1,0 ([0,963; 1,0]) / 0,0 / 0,0 | `nonce_msb` (validated) |

Nguồn: `p256_control.json` của đợt 19/12/2026; tệp nằm trong `evidence/track-f/20261219T034715Z/` (bản biên tập đi kèm repo) và `runs/track-f/20261219T034715Z/` (bản gốc trên host đo); số liệu được ghi lại trong `docs/experiments/track-f.md`.

Ba kết luận đọc được từ bảng:

1. Implementation P-256 đúng (constant-time) **không cho tín hiệu phân biệt** trên cùng pipeline, kể cả khi hai lớp nonce khác nhau tới 128 bit độ dài. Đây chính là âm tính đối chứng.
2. Cùng pipeline đó **vẫn phát hiện** chênh timing thật trên số học P-256 khi implementation không constant-time (`nct`, 128 bit): chênh median 248 662 ns, CI loại 0, p = 2,56·10⁻³⁴, holdout accuracy 1,0, FP/FN = 0,0/0,0 ⇒ kết quả null ở các dòng `ct` **không** phải do pipeline mất nhạy.
3. Ở mức một bit MSB, implementation naive **cũng** không bị phát hiện: chênh median 3 259,5 ns nhưng CI [−180,0; 7 919,5] chứa 0 và giới hạn nhạy là 8 099,5 ns, tức nhiễu do số bit bật của nonce lấn át chênh một bit. Đây là **kết quả null trung thực của pipeline ở cỡ mẫu này**, không phải bằng chứng rằng implementation naive "không rò".

Kiểm tra tính đúng của backend đi kèm cùng artifact: 200/200 điểm `x(k·G)` khớp với `lab/common/ec.py::mul` (toạ độ affine, độc lập với libcrypto), hai backend cho cùng điểm trên mọi nonce, và 6/6 chữ ký ECDSA ghép từ `r` đo được xác minh hợp lệ. Nonce là bí mật của thí nghiệm nên không nằm trong artifact (chỉ có `nonces_sha256`); chúng nằm ở `runtime/truth/track-f-p256/`.

Phạm vi cần nhắc lại: đây là âm tính đối chứng cho **pipeline**, không phải tái hiện CVE-2024-13176; bản build 3.0.15/3.0.16 được đo riêng ở mục sau, ở mức phát hiện, với kết quả null.

#### 4.3.6 Corpus D6 và phép đo OpenSSL mức phát hiện

Corpus D6 (`data/public-corpus/D6/`) gồm 100 000 vết — 25 000 vòng × 4 bản ghi (hai target × hai lớp bit) — đo bằng probe C với `clock_gettime(CLOCK_MONOTONIC)` và bộ đếm phần cứng `cntvct_el0`, nhưng **workload là một bản đứng thay tổng hợp cho phép nhân vô hướng** (`work_scale = 20000`, nhãn `synthetic`), không phải phép đo CVE; cờ `host_suitable_for_cve_timing` ghi `false`. Metadata ghi rõ host, phiên bản Python, trình biên dịch, bộ đếm, checksum của hai lớp, và một ghi chú quan trọng: bộ đếm ảo ARM tick theo tần số bộ đếm hệ thống, **không phải** chu kỳ nhân.

Hai thay đổi của phiên tái sinh 18/12/2026 (ghi trong `docs/experiments/corpus.md`) đáng được nêu vì chúng ảnh hưởng tới cách đọc corpus:

- **Timestamp thuộc bản ghi đo.** `timestamp_ns` do chính probe đọc `clock_gettime` **ngay trước** phép đo mà nó gắn nhãn (nằm ngoài vùng đo để không làm dài `wall_time_ns`), và là ns đơn điệu kể từ lúc boot — **không** phải epoch và không phải nhãn gán lúc ghi file như trước đây.
- **Đo xen kẽ theo từng cặp.** Trước đây probe chạy hai lần tuần tự (toàn bộ `vuln`, rồi toàn bộ `ct`), nên nhiễu nền và trôi nhiệt dồn về một phía. Nay **một tiến trình** đo cả hai target: mỗi trial đo `vuln` và `ct` sát nhau, và target đo trước **đổi luân phiên theo trial** (trial chẵn: `vuln, ct`; trial lẻ: `ct, vuln`); trong một target, `bit0` rồi `bit1`. Bố cục được ghi trong `timing-metadata.json` (`order`, `interleave`).

Số liệu của lần tái sinh này: median `wall_time_ns` là 40 ns cho `vuln_bit0` và 26 680–26 681 ns cho ba lớp còn lại; median theo bộ đếm là 1 cho `vuln_bit0` và 668 cho ba lớp còn lại; toàn bộ 100 000 vết nằm trong khoảng `measure_span_ns` ≈ 2,27 giây. So với corpus đã commit trước phiên này, median của các lớp dài thay đổi từ 33 360 ns thành ~26 680 ns (theo bộ đếm: 834 tick thành 668 tick), trong khi `vuln_bit0` vẫn là 40 ns và **checksum workload trùng hệt** (`vuln` `06c5b05f5289df20`, `ct` `0169ce27b3860a90`) — tức lượng công việc không đổi, nhưng **không chỉ** thứ tự đo và timestamp đổi: `data/public-corpus/D6/timing-metadata.json` của lần tái sinh ghi host `Linux-7.0.0-1013-oracle-aarch64-with-glibc2.36` (trước đó `…-glibc2.39`), Python `3.12.16` (trước đó `3.12.3`) và compiler `gcc (Debian 12.2.0-14+deb12u1) 12.2.0` (trước đó `gcc (conda-forge gcc 15.3.0-7) 15.3.0`), nên chênh lệch thời gian **không** thể quy cho riêng phép đo xen kẽ. Bản ghi phiên 18/12 **không** gán nguyên nhân cho chênh lệch thời gian đó (khác lần chạy, khác host và toolchain; trước đây hai target chạy ở hai tiến trình riêng, nay chung một tiến trình), và báo cáo này cũng không.

Phép đo trên bản dựng thật được ghi trong `data/public-corpus/D6/openssl-cve-2024-13176-timing.json`: OpenSSL 3.0.15 (bản lỗi) và 3.0.16 (bản vá), ký ECDSA trên P-521, 3000 chữ ký mỗi bản, bộ đếm `cntvct_el0`, không phải RDTSC. Kết quả là **null**: median 5 157 560 ns so với 5 152 320 ns, chênh 5 240 ns (khoảng 0,10%), khoảng p10–p90 chồng lấn, `detectable = false`. Record còn ghi `difference.exceeds_tick = true` — 5 240 ns lớn hơn độ phân giải 40 ns của bộ đếm — nên `detectable = false` là do hai khoảng p10–p90 chồng lấn (`p10_p90_disjoint = false`), **không** phải do chênh lệch nhỏ hơn một tick. Tên đường cong **không** nằm trong record (record không có trường `curve`): P-521 đến từ chính probe đã sinh ra nó — `lab/track_f/probe/ossl_sign_bench.c` (chú thích dòng 1 và `EVP_EC_gen("P-521")` ở dòng 27), biên dịch và chạy qua `lab/track_f/openssl_adapter.py`. Cờ `key_extraction_attempted = false` và `key_recovered = false` được ghi tường minh. Vì vậy, đồ án không tuyên bố rằng CVE-2024-13176 quan sát được hay không quan sát được trên host này; nó chỉ tuyên bố rằng ở mức phát hiện, trên host này, không thấy khác biệt.

Phép đo chuẩn ở mức ~300 ns trên host Linux x86_64 có ghim nhân và tắt turbo **chưa được thực hiện**: <!-- PENDING:track-f-x86-64-pinned -->.

#### 4.3.7 Hai mức kết luận

Bản constant-time được đo lại trên cùng host và cùng ngân sách, và báo cáo **hai mức độc lập** (`fixed_retest.json`, 19/12/2026):

| Mức | Kết quả |
|---|---|
| Phát hiện rò rỉ | `not_detected` (cỡ hiệu ứng 0, CI [0; 0] ns, giới hạn nhạy 40 ns) |
| Khôi phục khoá | `not_attempted` (cổng đóng, không có rò rỉ đã xác minh) |

Bản ghi kèm hai ghi chú trung thực: *"p>0.05 does not prove the absence of leakage; bounded by timer resolution and trial count"* và nhãn *"synthetic constant-time build (not a real-CVE host measurement)"*.

Việc tách hai mức này là bắt buộc: một báo cáo gộp "không phát hiện" và "không khôi phục được khoá" thành một kết luận duy nhất sẽ che mất sự khác biệt giữa "phương pháp chưa đủ nhạy" và "khoá còn an toàn".

### 4.4 Track G — chính sách xác minh chữ ký và phát lại

#### 4.4.1 Taxonomy và từ vựng verdict

Taxonomy gốc của track (mục G01 của `docs/experiments/track-g.md`) xây trên một sơ đồ ký duy nhất — ECDSA trên secp256k1, đúng sơ đồ mà hợp đồng Router dùng — và được so sánh giữa các chính sách xác minh khác nhau. Corpus D5 hiện mở rộng thêm hai sơ đồ (Ed25519 và JWT ES256) nhưng giữ nguyên nguyên tắc: mọi fixture cố định **cùng byte thông điệp, cùng sơ đồ, cùng đường cong**, để sự khác biệt phản ánh chính sách chứ không phải sự nhầm lẫn giữa băm và văn bản thuần.

Sáu lớp fixture gốc: `valid` (chữ ký chuẩn, low-s, trong miền), `malleable` (hợp lệ về mặt toán nhưng không chuẩn, ví dụ biến thể high-s), `range` (scalar ngoài miền, ví dụ `r = 0`, `s = 0` hoặc `s ≥ n`), `encoding` (serialization sai, ví dụ raw 65 byte ở nơi cần DER), `length` (độ dài byte bị cắt hoặc đệm), và `field` (một trường đã ký bị thay đổi sau khi ký). Ba lớp bổ sung cho hai sơ đồ mới: `non_canonical` (biểu diễn không chuẩn của Ed25519 hoặc JWS), `alg_confusion` (header `alg` không khớp với khoá) và `expired` (token hết hạn).

Một adapter xác minh trả về **đúng một** trong bốn verdict: `accept` (hợp lệ theo chính sách này), `reject` (không hợp lệ theo chính sách này — một sự từ chối có chủ đích), `error` (adapter crash, hết thời gian hoặc không chạy được — **không bao giờ** được tính là một sự từ chối an toàn), và `n_a` (sơ đồ hoặc đường cong không được adapter hỗ trợ — không phải giả mạo, cũng không phải từ chối).

Ma trận hỗ trợ giữa chính sách và sơ đồ: `strict_evm` (ép low-s, `0 < r, s < n`) và `lax_evm` (chấp nhận high-s) hỗ trợ secp256k1 ECDSA và trả `n_a` cho Ed25519; chính sách `ed25519` thì ngược lại. Hai chính sách bổ sung cho JWT ES256 là `jwt_es256_strict` và `jwt_es256_weak` (chấp nhận high-s).

#### 4.4.2 Corpus D5 và ma trận vi phân

Corpus D5 (`data/public-corpus/D5/verification.json`) hiện gồm 12 fixture trên ba sơ đồ (secp256k1, Ed25519, JWT ES256) và 28 dòng ma trận, sinh bởi sáu adapter (`strict`, `lax`, `ed25519_na`, `jwt_es256_strict`, `jwt_es256_weak`, `ed25519_strict`) trên năm thư viện: pyca/cryptography 50.0.2 (chạy trong tiến trình, dùng OpenSSL đi kèm), một verifier secp256k1 tham chiếu thuần Python, OpenSSL 3.0.22 (qua CLI, ở mức thư viện, không có chính sách), Bouncy Castle `bcprov-jdk18on` 1.78.1 (trong image `ecclab/bc`, verdict phát lại từ log đã commit khi không có Docker) và node-forge 1.3.3 (chỉ có verifier Ed25519; ECDSA là `n_a` trung thực vì phiên bản này không có verifier ECDSA, không phải vì lỗi).

Mỗi dòng ma trận tách ba thứ: `expected` (kỳ vọng **theo chính sách của chính adapter đó**, với `expected_basis` cho biết cơ sở: chính sách strict, sơ đồ không hỗ trợ, chính sách lỏng từ chối malformed, chính sách lỏng chấp nhận high-s, chính sách yếu vẫn giữ các kiểm tra khác, v.v.), `expected_policy` (mục tiêu của chính sách strict sau khi vá) và `library_verdicts` (verdict **thô** của từng thư viện, không áp chính sách low-s/range/alg/exp). Trường `library_na_reasons` ghi lý do `N/A` của từng thư viện, và `error` không bao giờ bị gộp vào `reject`. Tất cả 28 dòng đều khớp (`match = true`). Đúng **một** dòng mang `cve_tag` — fixture `G-ed25519-noncanon-0` (CVE-2026-33895), nơi node-forge là thư viện duy nhất trong năm thư viện trả `accept` cho scalar không chuẩn.

Cách đặt kỳ vọng theo từng adapter là một sửa đổi quan trọng: khi dùng chung một cột "kỳ vọng strict" cho mọi adapter, 8 trên 28 dòng trông như thất bại dù thực ra đúng thiết kế — ví dụ adapter `lax` chấp nhận high-s là **đúng** với chính sách của nó.

#### 4.4.3 Bằng chứng on-chain: crypto hợp lệ khác business hợp lệ

Bằng chứng về phát lại và uỷ quyền nằm ở bộ test `contracts/test/trackg/Replay.t.sol` (4 test, chạy bằng `forge test --match-path 'test/trackg/*'`). Bốn ca được ghi lại:

| Ca | Trạng thái mật mã | Kết quả nghiệp vụ | Router revert | Reserves / nonce |
|---|---|---|---|---|
| Phát lại một đơn hàng đã tiêu (cùng chữ ký) | ECDSA hợp lệ | bị từ chối | `InvalidNonce` | không đổi |
| Biến thể high-s của một đơn hàng mới | ECDSA hợp lệ (không chuẩn) | bị từ chối | `InvalidSignature` (strict low-s) | không đổi |
| Đổi người nhận sau khi ký | ECDSA hợp lệ trên digest cũ | bị từ chối | `InvalidSignature` | không đổi |
| Sai domain chainId | ECDSA hợp lệ, sai domain | bị từ chối | `InvalidSignature` | không đổi |

Kết luận: việc chấp nhận về mặt mật mã (một chữ ký ECDSA hợp lệ về toán) khác với việc chấp nhận về mặt nghiệp vụ (một lệnh swap làm thay đổi trạng thái). Router kiểm tra nonce, domain và low-s nghiêm ngặt, nên cả phát lại lẫn malleability đều không tạo ra lệnh swap thứ hai. Tầng khử trùng lặp ở backend chặn việc gửi trùng trước khi tới chuỗi.

#### 4.4.4 Chính sách đã vá và kiểm soát hồi quy

Chạy corpus D5 qua chính sách lỏng (trước) và chính sách EVM nghiêm ngặt (sau):

| Fixture | Lớp | Lỏng (trước) | Nghiêm ngặt (sau) |
|---|---|---|---|
| `G-valid-0` | valid | accept | accept |
| `G-malleable-0` | malleable | **accept** | reject |
| `G-range-0` | range | reject | reject |
| `G-field-0` | field | reject | reject |
| `G-encoding-0` | encoding | reject | reject |
| `G-length-0` | length | reject | reject |

Bản vá **đóng** khoảng trống high-s và **không gây hồi quy** (`regressions == []`): control hợp lệ vẫn được chấp nhận. Việc chống phát lại được xử lý riêng bằng nonce đơn hàng và `orderHash` trên chuỗi.

Trong ứng dụng, ở profile `G_weak_policy`, backend chấp nhận high-s ở bước xác minh (trả về `202`), nhưng Router on-chain vẫn từ chối, nên relayer ghi trạng thái `rejected`; ở profile `fixed`, backend từ chối ngay với `422`. Tác động thật của lỗi này vì thế là **gây rối đơn hàng**, không phải chi tiêu thay người dùng — một điểm được ghi trung thực trong kịch bản demo.

### 4.5 Vòng lặp đề bài: đọc bảng cycle

Bảng "Vòng lặp đề bài" ở đầu chương (mục 4.0.1) liệt kê các run `cycle` và verdict của chúng. Mỗi profile là một file tham số; cuộc tấn công giữ nguyên (solver, corpus, seed, ngân sách) ở cả hai lần chạy, và khác biệt duy nhất đến từ file tham số. Mỗi lần chạy ghi `runs/cycles/<track>-<ts>/cycle.json` với bốn trường: `before` (profile, outcome, manifest, curve, build), `after` (tương tự với profile `fixed`), `attack_unchanged` và `parameter_changed` (đường dẫn file profile trước và sau).

Verdict có bốn giá trị: `fixed_verified` (tấn công thành công ở bản lỗi và bị chặn sau khi đổi tham số), `not_fixed` (tấn công vẫn thành công sau khi đổi), `attack_never_worked` (tấn công không thành công ngay từ bản lỗi, nên không chứng minh được điều gì về bản vá) và `inconclusive` (một phía không chạy hoàn tất — ví dụ solver hết thời gian hoặc crash). Quy tắc `inconclusive` được thêm vào sau khi đánh giá độc lập phát hiện rằng kết quả `inconclusive` của solver trước đó bị gộp vào `blocked`/`not_recovered`, dẫn tới verdict `fixed_verified` ngay cả khi phía sau chưa chạy xong.

Bằng chứng từ phiên 19/12/2026 (bốn vòng lặp chạy lại trên cây làm việc cuối cùng; bản biên tập trong `evidence/cycles/*/cycle.json`) cho thấy cả bốn track đều đạt `fixed_verified`: D chuyển từ `recovered` sang `blocked` với 111 truy vấn oracle; E từ `recovered` sang `blocked` với 6 chữ ký trên 10 seed (10/10 → 0/10); F từ `detected` sang `not_detected` với 400 mẫu trên probe tổng hợp; G từ `accepted_invalid` sang `enforced` với 6 fixture. Manifest của mỗi lần chạy ghi đúng `curve` và `build` của thứ bị tấn công — ví dụ với F là `lab/track_f/probe/probe.c` cùng giá trị `timing.build` — chứ không dùng nhãn chung chung.

Cần nhấn mạnh điều mà vòng lặp này **không** chứng minh. Nó chứng minh rằng thay đổi đúng một tham số cấu hình làm cùng một cuộc tấn công chuyển từ thành công sang thất bại, trên cùng một bộ solver, corpus, seed và ngân sách. Nó không chứng minh rằng bản vá an toàn trước mọi cuộc tấn công khác, cũng không chứng minh rằng hệ thống đã sẵn sàng cho sản xuất.

### 4.6 Đối chiếu với mốc công bố

Bảng "So sánh với mốc công bố" ở đầu chương (mục 4.0.2) đặt ba mốc đã công bố cạnh những gì đồ án này có. Cột số lượng đã công bố **trích từ bản đề xuất** `docs/spec/Proposal_Master_Topic14_ECC_Format_v2.docx` — bản đề bài `Topic_14_..._Revised.docx` không có các con số này — và đã được **đối chiếu với bản gốc ngày 20/12/2026** trên DBLP, IACR ePrint, arXiv và bản PDF của USENIX; log ở `docs/report/verification/dblp-iacr-reference-check-2026-12-20.txt`, bảng tóm tắt ở mục 10.8. Hai điều cần đọc kèm: con số 900 không nằm trong bản arXiv của TPM-FAIL mà nằm trong bài Minerva, và trích dẫn tài liệu thứ ba của bản đề xuất thiếu bốn tác giả cùng số trang.

Ba mốc đó là: PuTTY trên P-521 với độ thiên lệch nonce (CVE-2024-31497), được mô tả là khoảng ~60 chữ ký có thể lộ khoá; Minerva (CVE-2019-14318 và các advisory liên quan) với khoảng ~500 / 1200 / 2100 chữ ký trên dữ liệu mô phỏng / thư viện / smartcard; và TPM-FAIL với khoảng ~40 000 chữ ký, giảm còn ~900 chữ ký khi Minerva chạy trên cùng bộ dữ liệu TPM-FAIL. Chính bản đề xuất ghi ở phần "Ghi chú về nguồn" rằng số liệu Minerva và TPM-FAIL lấy từ bản tóm tắt tìm kiếm và cần đối chiếu với bản gốc. Việc đối chiếu ấy đã làm ngày 20/12/2026: cả ba con số (500/1200/2100, 40 000 và 900) đều khớp bản gốc, với hai lưu ý nêu ở mục 10.8.

Điều đồ án này **không** làm là đạt tới các con số đó. Với PuTTY, đồ án dùng đường cong P-521 thật và cơ chế thiên lệch 9 bit thật, nhưng chữ ký là synthetic và đồ án không tái hiện PuTTY; chỉ có **cỡ mẫu** của cơ chế là so sánh được — 80 chữ ký trong thí nghiệm của đồ án nằm cùng bậc độ lớn với ~60 chữ ký được công bố. Với Minerva, đồ án đo timing cục bộ với cỡ hiệu ứng và khoảng tin cậy, nhưng trên probe tổng hợp và trên một host không đủ chuẩn; số công bố không được dùng làm mục tiêu phải đạt. Với TPM-FAIL, đồ án chỉ so sánh được **chiều hướng** — sự khác biệt trước và sau khi vá trên cùng một runner — chứ không so sánh con số tuyệt đối, vì leak model, thiết bị và ngưỡng đo đều khác.

Nguyên tắc chung khi đọc bảng này là: hai con số chỉ so sánh được khi cùng leak model, cùng thiết bị hoặc cùng điều kiện đo, và cùng ngưỡng. Khi không thoả mãn, việc đặt chúng cạnh nhau chỉ có tác dụng định hướng.

### 4.7 Tổng kết chương

Bốn track tấn công của đồ án có một cấu trúc chung: mỗi track xác định một mô hình kẻ tấn công tường minh, dựng một target có lỗi và một target đã vá trên cùng một dây chuyền, đo bằng số liệu có khoảng tin cậy, giữ lại mọi thất bại, và để một evaluator độc lập xác minh bằng toán.

Kết quả định lượng đạt được là: Track D khôi phục đầy đủ khoá tĩnh của receiver trên đường cong toy với 111 truy vấn oracle và bị chặn hoàn toàn bởi một bước kiểm tra điểm; Track E khôi phục khoá ECDSA từ nonce thiên lệch với tỉ lệ thành công 1,00 trên các cấu hình đủ dữ liệu và 0,00 trên các control âm, đồng thời khôi phục được khoá P-521 thật trên đường cong thật bằng LLL có recentering; Track F phát hiện rò rỉ trên probe tổng hợp với cỡ hiệu ứng 1,96 và khoảng tin cậy loại 0 — số của vòng lặp `evidence/track-f/20261219T033133Z/analysis.json`, còn lần đo bằng chứng đầy đủ `evidence/track-f/20261219T034715Z/analysis.json` cho 2,0 (mục 4.3.2–4.3.3) — không phát hiện trên bản constant-time, và ghi nhận một kết quả null ở mức phát hiện trên cặp OpenSSL thật; Track G đóng khoảng trống high-s mà không gây hồi quy, và chứng minh bằng bằng chứng on-chain rằng một chữ ký hợp lệ về toán không tạo ra thay đổi trạng thái thứ hai. Các con số của Track F gắn với từng lần đo — mỗi lần tái sinh bộ bằng chứng lại cho một giá trị khác — nên báo cáo dẫn artifact cụ thể chứ không nêu một con số chung.

Những gì chưa đạt được cũng rõ ràng như những gì đã đạt. Phép đo timing chuẩn trên host x86_64 có ghim nhân vẫn chưa được thực hiện (mục 4.3.6). Bảng hồ sơ lattice của Track E chưa có đối chiếu độc lập cho chính thời gian, số chiều và `δ` (ví dụ bằng SageMath): mọi con số đến từ `fpylll` và bộ ký của lab, còn phép đối chiếu bằng công cụ ngoài ở mục 10.10 chỉ kiểm ứng viên khoá. Nhánh CRT trên receiver P-256 thật đã chạy (mục 4.1.4) nhưng mới phủ 84,118 bit trên 256, nên `d` vẫn `null` và khôi phục đầy đủ đòi hỏi modulus ≥ `n`. Các hạng mục còn mở được đánh dấu bằng marker `<!-- PENDING:... -->` ngay tại chỗ chúng thuộc về, và được liệt kê đầy đủ ở phụ lục. Ngược lại, ba hạng mục từng được ghi là chưa làm nay đã có số đo: sweep theo số chữ ký `N` (mục 4.2.5), bảng thời gian/chiều/`δ` của lattice theo từng mô hình rò rỉ (mục 4.2.5) và CRT trên receiver P-256 thật (mục 4.1.4); đánh giá FP/FN trên tập holdout tách riêng của Track F có ở mục 4.3.3 và âm tính đối chứng trên số học P-256 thật ở mục 4.3.5.

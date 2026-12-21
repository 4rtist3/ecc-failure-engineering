# Báo cáo: ECC Cryptanalysis & Implementation Failure Engineering

**Khung báo cáo 40–60 trang** — cấu trúc + bảng số **thật** từ artifact. Văn xuôi diễn giải do tác giả biên soạn; các mục còn mở được đánh dấu `<!-- PENDING:… -->` và liệt kê ở phụ lục 10.2 để tác giả hoàn thiện. Mọi số liệu truy được tới `evidence/` và `data/public-corpus/`; không chứa private key. Báo cáo dài **47 996 từ** (đếm bằng `len(md.split())`, cùng cách đếm mà `docs/report/README.md` ghi); số trang phụ thuộc định dạng nộp nên báo cáo không tự nhận một con số trang — cách quy đổi và **số trang đo được** ghi ở `docs/report/README.md`, còn `scripts/docs/export_report.py` xuất chính `report.md` ra `.docx`/`.pdf` và đo số trang thật của PDF (log đo ở `docs/report/verification/report-export-w14-2026-12-20.txt`).


## 1. Mở đầu

Bối cảnh, mục tiêu, phạm vi (sàn swap EVM cục bộ + lab ECC 4 track + 7 CVE).

### 1.1 Bối cảnh

Mật mã đường cong elliptic (ECC) hiện diện ở gần như mọi tầng của một ứng dụng blockchain thực tế: chữ ký ECDSA trên secp256k1 dùng cho ví và giao dịch, ECDH dùng để mã hoá kênh gửi đơn hàng, và Ed25519 xuất hiện trong một số thành phần xác thực. Ở mức toán học, độ an toàn của các sơ đồ này dựa trên bài toán logarit rời rạc trên nhóm điểm của đường cong, một bài toán mà các thuật toán tổng quát đã biết đều cần khoảng `O(√n)` phép toán nhóm với `n` là bậc của nhóm. Với các đường cong chuẩn như P-256, secp256k1 hay P-521, con số đó nằm ngoài khả năng tính toán thực tế.

Điểm yếu thực sự của ECC trong các hệ thống đang chạy hầu như không nằm ở toán học, mà nằm ở **cách cài đặt**. Một thư viện bỏ sót một bước kiểm tra điểm đầu vào, một bộ sinh nonce ký để lộ vài bit cao của số ngẫu nhiên, một nhánh điều kiện phụ thuộc vào bit bí mật, hay một bộ xác minh chấp nhận biểu diễn không chuẩn của chữ ký, đều có thể biến một bài toán logarit rời rạc có độ khó `2^128` thành một bài toán giải được trong vài phút. Lịch sử các lỗ hổng công khai trong Bouncy Castle, go-jose, PuTTY, OpenSSL, pyca/cryptography và node-forge minh hoạ đúng điều đó: cùng một đường cong chuẩn, nhưng hành vi của phần mềm quyết định kết quả.

Đề tài của báo cáo này — *ECC Cryptanalysis & Implementation Failure Engineering* (Topic 14) — được đặt ra trong bối cảnh đó. Thay vì hỏi "đường cong này có an toàn không", đề tài hỏi một câu khó hơn và sát thực tế hơn: **khi một cài đặt cụ thể có lỗi, năng lực tấn công thực sự đạt tới đâu, bằng chứng nào chứng minh điều đó, và sau khi vá thì cùng cuộc tấn công đó còn hiệu lực không**.

### 1.2 Hai khối sản phẩm

Đồ án gồm hai khối gắn chặt với nhau, cùng dùng chung một kho mã nguồn và một bộ quy ước về bằng chứng.

Khối thứ nhất là **một sàn swap EVM cục bộ** hoạt động trên chuỗi anvil (chainId 31337): người dùng ký một lệnh swap theo chuẩn EIP-712 trong ví, ứng dụng web mã hoá lệnh đó thành một envelope JWE (ECDH-ES + A256GCM trên P-256) rồi gửi cho backend; backend giải mã, kiểm tra chữ ký, tạo đơn hàng và giao việc cho relayer; relayer ký và gửi giao dịch `executeSwap` lên hợp đồng Router; Router tự xác minh lại mọi điều kiện ảnh hưởng tới token trước khi thực thi. Mục đích của khối này không phải là xây dựng một sàn giao dịch hoàn chỉnh, mà là tạo ra một **hệ thống thật** có đủ các bề mặt mật mã (ký, mã hoá, xác minh, quản lý khoá, triển khai container) để các lỗi cài đặt có chỗ để tồn tại và để lộ tác động.

Khối thứ hai là **phòng thí nghiệm nghiên cứu** gồm bốn track tấn công D (invalid-curve / small-subgroup trên receiver ECDH), E (rò rỉ nonce ECDSA và bài toán Hidden Number Problem), F (kênh phụ thời gian) và G (chính sách xác minh chữ ký và phát lại), ba baseline toán học A/B/C, một bộ adapter tái lập lỗ hổng lịch sử, và một corpus công khai `D1–D8` có nhãn rõ ràng. Phòng thí nghiệm này không chạy trên hệ thống của ai: toàn bộ target là do repo tự dựng, khoá là khoá lab, token là token không có giá trị.

### 1.3 Mục tiêu

Mục tiêu gốc của đề bài được phát biểu dưới dạng một vòng lặp: *hệ thống có sẵn lỗi → tấn công thành công → chỉnh tham số → chạy lại đúng cuộc tấn công đó → thất bại*. Vòng lặp này được hiện thực bằng sáu profile triển khai (`standard`, `fixed`, `D_missing_validation`, `E_nonce_bias`, `F_vulnerable_build`, `G_weak_policy`), mỗi profile lỗi tắt **đúng một** control bảo mật, và bằng lệnh `make cycle TRACK=<D|E|F|G>` chạy trọn vòng lặp rồi tự chấm kết quả.

Từ mục tiêu gốc, báo cáo này theo đuổi bốn mục tiêu cụ thể:

1. **Định lượng năng lực tấn công**: với mỗi lớp lỗi, xác định cần bao nhiêu truy vấn, bao nhiêu chữ ký, bao nhiêu vết đo để đạt được một kết quả có kiểm chứng; đồng thời giữ lại mọi thử nghiệm thất bại để tỉ lệ thành công không bị chọn lọc.
2. **Tách bạch các mức kết luận**: phát hiện rò rỉ khác với khôi phục khoá; lộ khóa receiver khác với lộ khóa ví; một chữ ký không chuẩn được chấp nhận khác với việc ký được một thông điệp mới. Báo cáo không được phép gộp các mức này lại.
3. **Chứng minh bằng bằng chứng tái lập được**: mọi con số trong báo cáo phải truy được tới một artifact hoặc một tài liệu đã commit; solver không được đọc ground truth; evaluator luôn xác minh bằng toán (ví dụ `d·G = Q`) chứ không tin lời khai của solver.
4. **Nêu rõ giới hạn**: những gì chưa đo, chưa dựng được, hoặc đo được nhưng không đủ điều kiện để kết luận, phải được ghi lại thành trạng thái trung thực thay vì được làm cho đẹp.

### 1.4 Phạm vi và những gì nằm ngoài phạm vi

Phạm vi của đồ án là môi trường nghiên cứu cục bộ. Mọi mã tấn công chỉ nhắm vào chuỗi lab (anvil, chainId 31337), token không có giá trị (`LBA`, `LBB`), khoá dev của anvil và các target do repo tự dựng. Không có target nào ngoài lab, không có tài sản thật, không thu thập dữ liệu người dùng. Lỗi chỉ được bật qua file profile do operator chọn lúc dựng môi trường; ứng dụng web không có nút bật hay tắt lỗi.

Nằm ngoài phạm vi — và được ghi rõ trong threat model để không ai phải suy đoán — là: fault injection (thành phần `W_fault` trong mô hình work factor), phân tích công suất và điện từ, HSM vật lý, MEV và front-running, bridge, nhiều pool, token fee-on-transfer hoặc rebasing, tài sản thật, Kubernetes, và forward secrecy cho kênh envelope.

Về phía lỗ hổng lịch sử, đồ án tái lập 7 hồ sơ CVE trong phạm vi một phòng thí nghiệm môn học: dựng bản dựng thật ở nơi khả thi, dựng mô phỏng ở mức lớp lỗi ở nơi không khả thi, và ghi rõ phần nào **không** phải binary gốc. Đồ án không phát hành exploit cho sản phẩm thật.

### 1.5 Phương pháp làm việc

Phương pháp của đồ án là **thực nghiệm có kiểm soát**, không phải mô phỏng lý thuyết. Mỗi track được tổ chức theo cùng một dây chuyền: target (thành phần có lỗi và bản vá) → generator sinh corpus → solver (mã tấn công) → evaluator độc lập → manifest ghi lại bằng chứng. Ground truth (khóa, nonce, seed sinh khóa) nằm trong thư mục riêng chỉ evaluator đọc; solver chỉ nhận input công khai.

Thống kê được dùng một cách có kỷ luật: lưới tham số được chốt **trước** khi chạy; mọi trial, kể cả thất bại và cấu hình quá ít dữ liệu, đều được giữ lại; tỉ lệ thành công đi kèm khoảng tin cậy Wilson 95%; quyết định phát hiện rò rỉ dựa trên cỡ hiệu ứng và khoảng tin cậy trước, p-value sau; và một kết quả null luôn được báo cáo kèm giới hạn cảm biến của phép đo.

Cuối cùng, toàn bộ báo cáo này được **sinh lại từ artifact** bằng `python -m lab.reporting.thesis`: các bảng số (trạng thái CVE, registry corpus, so sánh bản lỗi và bản vá, tổng hợp run, mốc công bố) đến từ dữ liệu trên đĩa, còn phần văn xuôi diễn giải do tác giả hoàn thiện. Cách làm này bảo đảm rằng khi dữ liệu thay đổi, bảng số thay đổi theo, và người đọc có thể kiểm tra lại từng con số.

Bản đồ tổng quát của mô hình cũng được sinh theo đúng cách đó: `python -m lab.reporting.model_overview` dựng hình từ `ontology/system.yaml`, `lab/work_factor.py`, các file `deploy/profiles/*.yaml` và `evidence/run-index.json`, nên không ô nào trên hình được gõ tay. Tài liệu giải thích hình nằm ở `docs/report/model-overview.md`, còn bản in nằm ở mục 8.0 của báo cáo.

### 1.6 Cấu trúc báo cáo

Báo cáo gồm mười chương. Chương 2 trình bày cơ sở toán học cần thiết, từ nhóm điểm trên đường cong, bài toán logarit rời rạc, ECDH và ECDSA, tới bài toán Hidden Number Problem, mô hình work factor hiệu dụng và các công cụ thống kê được dùng xuyên suốt. Chương 3 mô tả mô hình đe doạ: năm vùng tin cậy, sáu profile và bảy control, cùng phân loại các thất bại triển khai.

Chương 4 là chương dài nhất, trình bày chi tiết bốn track tấn công D/E/F/G: mô hình oracle, cấu hình thí nghiệm, số liệu đo được, bản vá, và những gì chưa làm được. Chương 5 trình bày ba baseline toán học A/B/C đóng vai trò kiểm chứng đường ống và đối chứng. Chương 6 bàn về 7 hồ sơ CVE lịch sử với trạng thái thực và so sánh trước/sau vá.

Chương 7 mô tả corpus `D1–D8`, cách ly ground truth, sao lưu/khôi phục và tái lập. Chương 8 bàn về thống kê và cách đọc các con số, kể cả việc đối chiếu với các mốc đã công bố. Chương 9 kết luận với đóng góp, giới hạn và hướng mở rộng. Chương 10 là phụ lục bằng chứng.

### 1.7 Quy ước trình bày và giới hạn của báo cáo

Ba quy ước được áp dụng xuyên suốt. Thứ nhất, mọi con số xuất hiện trong văn xuôi đều phải đọc được từ một artifact đã commit hoặc một tài liệu đã commit; khi một con số chưa tồn tại, báo cáo ghi một marker `<!-- PENDING:... -->` tại đúng chỗ đó thay vì điền một giá trị ước lượng, và danh sách các marker được liệt kê ở phụ lục. Thứ hai, báo cáo phân biệt rõ **số đo** (đo được từ artifact), **số mô hình** (ước lượng từ tham số đại diện, ví dụ bảng work factor) và **số trích dẫn từ đề bài** (ví dụ các mốc công bố của PuTTY, Minerva, TPM-FAIL). Thứ ba, các phát biểu về tác động luôn kèm phạm vi: "làm lộ bí mật của envelope" không đồng nghĩa với "lấy được khóa ví".

Báo cáo này có ba giới hạn cần nói ngay từ đầu. Thứ nhất, toàn bộ phép đo thời gian được thực hiện trên host Linux aarch64 với bộ đếm thô (40 ns mỗi tick), không phải trên host Linux x86_64 có ghim nhân và tắt turbo như đề bài yêu cầu cho phép đo CVE ở mức ~300 ns. Thứ hai, bằng chứng chạy thật có hai bản: thư mục `runs/` nguyên bản vẫn bị `.gitignore` và chỉ tồn tại trên host đo, còn repo chứa `evidence/` — bản đã biên tập của `runs/` (manifest và artifact công khai, đường dẫn tương đối, **không** có ground truth) — cùng corpus công khai `D1–D8`. Vì vậy mọi con số trong báo cáo đọc được từ `evidence/`, từ corpus hoặc từ tài liệu đã commit, chứ không cần tới `runs/`: bảng run ở chương 4 và chương 8 đọc `evidence/run-index.json`, tức phép chiếu đã commit của `runs/**/manifest.json`, nên `report.md` tái sinh được từ một bản clone sạch. Thứ ba, các thí nghiệm trên đường cong toy minh hoạ **cơ chế**, không ngoại suy thành mức an toàn của đường cong chuẩn; báo cáo không tuyên bố P-256 hay bất kỳ đường cong chuẩn nào bị phá, và không tuyên bố khóa sản phẩm nào bị lộ.

## 2. Cơ sở lý thuyết ECC

Đường cong elliptic, ECDLP, ECDH, ECDSA, HNP.

### 2.1 Nhóm điểm trên đường cong elliptic

Cho số nguyên tố `p > 3` và hai hệ số `a, b ∈ F_p` thoả `4a³ + 27b² ≠ 0 (mod p)`, đường cong elliptic dạng Weierstrass ngắn là tập

`E_{a,b}(F_p) = { (x, y) ∈ F_p × F_p : y² = x³ + a·x + b } ∪ { O }`

cùng với điểm vô cực `O`. Điều kiện khác không của định thức `Δ = −16(4a³ + 27b²)` bảo đảm đường cong không suy biến; khi `Δ = 0` ta có đường cong singular và phép cộng điểm không còn tạo thành nhóm — đây chính là trường hợp được đưa vào corpus D1 dưới tên `unsafe-singular14` để minh hoạ.

Tập này là một nhóm Abel với phép cộng dựa trên công thức cộng dây cung và tiếp tuyến. Điểm quan trọng cho toàn bộ đề tài nằm ở công thức cộng: **nó chỉ dùng hệ số `a`, không dùng hệ số `b`**. Cụ thể, khi cộng hai điểm khác nhau `P = (x₁, y₁)` và `Q = (x₂, y₂)`, độ dốc là `λ = (y₂ − y₁)/(x₂ − x₁)`, và toạ độ điểm tổng là `x₃ = λ² − x₁ − x₂`, `y₃ = λ(x₁ − x₃) − y₁`; hệ số `b` không xuất hiện ở bất kỳ đâu. Hệ quả trực tiếp: một cài đặt nhân vô hướng nhận điểm `P` nằm trên đường cong khác `E_{a,b'}` (cùng `p`, cùng `a`, khác `b`) vẫn tính toán "bình thường" và cho ra một điểm nằm trên `E_{a,b'}`. Nếu `E_{a,b'}` có bậc mịn, ta tìm được các điểm bậc nguyên tố nhỏ và biến phép nhân vô hướng thành một oracle rò rỉ từng phần khoá. Đó là toàn bộ cơ sở của Track D.

Một đường cong "tốt" cho mật mã còn cần ba tính chất: bậc `n` là số nguyên tố (hoặc ít nhất có nhân tử nguyên tố lớn), hệ số `h` (cofactor) bằng 1 hoặc nhỏ, và điểm sinh `G` nằm trong nhóm con bậc nguyên tố. Khi `h = 1` và `n` nguyên tố, mọi điểm nằm trên đường cong đều là phần tử hợp lệ của nhóm, nên việc kiểm tra "điểm có nằm trên đường cong không" là đủ để loại bỏ toàn bộ lớp tấn công small-subgroup. Ngược lại, với đường cong có `h > 1` — hoặc với đường cong nhị phân SECT mà một số thư viện không kiểm tra nhóm con — việc kiểm tra phương trình đường cong là **không đủ**, và đó là lý do CVE-2026-26007 tồn tại.

### 2.2 Bài toán logarit rời rạc và các thuật toán tổng quát

Bài toán logarit rời rạc trên đường cong elliptic (ECDLP) phát biểu: cho `G` là điểm sinh bậc `n` và `Q = d·G`, tìm `d`. Các thuật toán tổng quát không khai thác cấu trúc nào của đường cong, nên độ phức tạp của chúng chỉ phụ thuộc vào `n`:

- **Baby-step giant-step (BSGS)**: cần `O(√n)` phép toán nhóm và `O(√n)` bộ nhớ; xác định, phù hợp cho nhóm nhỏ.
- **Pollard rho** (phân hoạch ba nhánh, phát hiện chu trình Floyd): cần `O(√n)` phép toán nhóm nhưng chỉ `O(1)` bộ nhớ; thực tế hơn BSGS khi nhóm lớn hơn.
- **Tìm kiếm vét cạn**: `O(n)`; chỉ dùng cho các kiểm thử hồi quy cực nhỏ.

Với `n ≈ 2^256`, `√n ≈ 2^128` phép toán nhóm — con số nằm ngoài khả năng tính toán. Đó là lý do bảo mật của P-256 và secp256k1 được đặt ở mức ~128 bit.

Tuy nhiên, "không có cấu trúc" là một giả định. Ba lớp đường cong có cấu trúc đặc biệt phá vỡ giả định đó:

- **Bậc mịn** (`N = ∏ qᵢ^{eᵢ}` với các `qᵢ` nhỏ): thuật toán Pohlig–Hellman đưa ECDLP về một bài toán con trong mỗi nhóm con bậc `qᵢ`, giải bằng BSGS, rồi ghép bằng định lý số dư Trung Hoa (CRT). Độ phức tạp bị chi phối bởi **nhân tử nguyên tố lớn nhất**, không phải bởi `N`. Đây là baseline B.
- **Đường cong anomalous** (`#E(F_p) = p`): tồn tại đẳng cấu hiệu quả giữa nhóm điểm và nhóm cộng `F_p`, nên ECDLP giải được trong thời gian đa thức. Trường `anomalous` trong corpus D1 đánh dấu đúng tính chất này.
- **Đường cong supersingular** (bậc nhúng nhỏ): cho phép chuyển ECDLP về bài toán logarit rời rạc trong trường hữu hạn mở rộng thông qua cặp (pairing); trường `embedding_degree` trong corpus D1 ghi lại bậc nhúng, bằng 2 cho `unsafe-supersingular14`.

Các đường cong chuẩn dùng trong đồ án (P-256, secp256k1, P-521) đều có `n` nguyên tố, `h = 1`, không anomalous, và `embedding_degree` không xác định trong phạm vi tính toán — nghĩa là chúng nằm đúng trong lớp "không có cấu trúc" mà các thuật toán tổng quát áp dụng.

### 2.3 Corpus đường cong D1

Corpus D1 (`data/public-corpus/D1/curves.json`) chứa mười hai đường cong, chia thành ba nhóm theo nguồn (`source`); trường `category` có sáu giá trị vì bốn đường cong teaching được tách theo lý do không an toàn:

- Năm đường cong **toy** (`toy16`, `toy20`, `toy24`, `toy28`, `toy32`) sinh bằng công cụ nội bộ, đều có bậc nguyên tố và `h = 1`, với mức an toàn tổng quát lần lượt là 8, 10, 12, 14 và 16 bit. Chúng được dùng cho các baseline và cho các thí nghiệm cần chạy trong ngân sách thời gian ngắn.
- Ba đường cong **chuẩn** (`P-256`, `secp256k1`, `P-521`) lấy tham số từ SEC 2 / FIPS 186-5, mức an toàn tổng quát 128 bit, 128 bit và 260,5 bit. Chúng xuất hiện trong corpus để các thí nghiệm có thể đối chiếu tham số, **không** phải để giải ECDLP trên chúng.
- Bốn đường cong **teaching** có chủ đích không an toàn: `unsafe-smooth20` (bậc 26000, `h = 36`, nhân tử nguyên tố lớn nhất 13), `unsafe-anomalous13` (anomalous), `unsafe-singular14` (singular) và `unsafe-supersingular14` (supersingular, bậc nhúng 2).

Việc đưa cả đường cong an toàn lẫn đường cong cố ý không an toàn vào cùng một corpus, với đầy đủ trường `discriminant_ok`, `generator_on_curve`, `n_prime`, `largest_prime_factor`, `anomalous`, `embedding_degree`, cho phép kiểm thử tự động rằng bộ phân loại đường cong không chỉ "nhãn mác" mà thật sự tính toán lại các tính chất.

### 2.4 ECDH và envelope JWE

Giao thức trao đổi khoá Diffie–Hellman trên đường cong elliptic (ECDH) cho phép hai bên thống nhất một bí mật chung: bên nhận công bố `Q = d·G`, bên gửi chọn nonce `k`, tính `R = k·G` và `Z = k·Q`; bên nhận tính `Z = d·R`. Hai cách tính cho cùng một điểm vì `k·Q = k·(d·G) = d·(k·G) = d·R`. Trong ứng dụng của đồ án, ECDH được dùng ở dạng ECDH-ES kết hợp với A256GCM để tạo envelope JWE Compact: khoá tĩnh `d` của receiver nằm ở backend, còn ứng dụng web chỉ đọc JWK công khai tương ứng.

Điểm yếu cố hữu của thiết kế này là **khoá tĩnh**: nếu `d` bị lộ, mọi envelope đã từng bị chụp lại đều giải mã được, vì không có forward secrecy. Đây là một giới hạn đã biết và được ghi trong bảng "còn mở" của tài liệu kiến trúc bảo mật; đề xuất khắc phục là dùng ECDH tạm thời, nhưng nằm ngoài phạm vi đồ án.

Về mặt toán học, ECDH trên đường cong có `h = 1` và `n` nguyên tố chỉ an toàn khi bên nhận **kiểm tra điểm đầu vào nằm trên đường cong trước khi nhân vô hướng**. Nếu bỏ bước kiểm tra đó, bên tấn công gửi một điểm `P` nằm trên `E_{a,b'}` có bậc nguyên tố nhỏ `r`; khi đó `d·P` chỉ phụ thuộc vào `d mod r`, và bằng cách dò `r` giá trị của `d mod r` (thông qua phản hồi chấp nhận hay từ chối của ứng dụng), bên tấn công thu được một đồng dư. Lặp lại với đủ nhiều số nguyên tố nhỏ `r₁, r₂, …, r_k` sao cho `r₁·r₂·…·r_k > n`, CRT cho ra `d` duy nhất trong `[0, n)`.

### 2.5 ECDSA: ký, xác minh và tính dẻo của chữ ký

Sơ đồ chữ ký số ECDSA trên đường cong bậc `n` với điểm sinh `G` và khoá `d` (công khai `Q = d·G`) ký một thông điệp có giá trị băm `z` (cắt còn `bitlen(n)` bit cao nhất) như sau:

1. Chọn nonce `k` ngẫu nhiên đều trong `[1, n−1]`.
2. Tính `R = k·G`, đặt `r = R.x mod n`; nếu `r = 0` thì chọn lại `k`.
3. Tính `s = k⁻¹·(z + r·d) mod n`; nếu `s = 0` thì chọn lại `k`.
4. Chữ ký là cặp `(r, s)`.

Xác minh: tính `u₁ = z·s⁻¹ mod n`, `u₂ = r·s⁻¹ mod n`, rồi kiểm tra `(u₁·G + u₂·Q).x mod n = r`.

Từ công thức ký, hai hệ quả trực tiếp rất quan trọng cho đồ án:

**Thứ nhất — tái sử dụng nonce phá khoá ngay lập tức.** Nếu hai chữ ký `(r, s₁)` và `(r, s₂)` dùng chung `k` cho hai giá trị băm `z₁ ≠ z₂`, thì `s₁ − s₂ = k⁻¹(z₁ − z₂) mod n`, suy ra `k = (z₁ − z₂)·(s₁ − s₂)⁻¹ mod n`, và `d = r⁻¹(s₁·k − z₁) mod n`. Không cần tìm kiếm, không cần lattice: đây là baseline C, một công thức đóng.

**Thứ hai — chữ ký không chuẩn tắc (malleability).** Vì `s` và `n − s` cho cùng một điểm `R` (do `−R = (x, −y)`), cặp `(r, n − s)` cũng là một chữ ký hợp lệ về mặt toán cho cùng thông điệp. Chính sách EVM chuẩn yêu cầu `s ≤ n/2` (low-s) để mỗi thông điệp chỉ có **một** biểu diễn chữ ký hợp lệ. Nếu một bộ xác minh bỏ qua ràng buộc này, cùng một lệnh có thể mang hai chữ ký "khác nhau" cùng hợp lệ, và mọi cơ chế khử trùng lặp dựa trên byte chữ ký sẽ hỏng. Với Ed25519, vấn đề tương tự xuất hiện ở dạng chấp nhận scalar `S ≥ L` — đúng là lỗi của node-forge trong CVE-2026-33895.

**Thứ ba — rò rỉ một phần nonce.** Nếu `k` không đều mà bị thiên lệch (ví dụ `b` bit cao bằng 0), mỗi chữ ký cho một bất phương trình tuyến tính xấp xỉ trên `d`, và việc giải đồng thời nhiều bất phương trình như vậy chính là bài toán Hidden Number Problem.

### 2.6 Hidden Number Problem và rút gọn lattice

Bài toán Hidden Number Problem (HNP), theo cách phát biểu của Boneh–Venkatesan và Howgrave-Graham–Smart, là: cho số nguyên tố `n`, biết các giá trị `tᵢ` và `aᵢ` sao cho `kᵢ = (tᵢ·d + aᵢ) mod n` và `|kᵢ − B/2| ≤ B/2` với `B` nhỏ hơn nhiều so với `n`, hãy tìm `d`. Từ ECDSA, với `rᵢ`, `sᵢ`, `zᵢ` công khai, ta có `kᵢ ≡ (zᵢ + rᵢ·d)·sᵢ⁻¹ (mod n)`, tức `kᵢ ≡ tᵢ·d + aᵢ (mod n)` với `tᵢ = rᵢ·sᵢ⁻¹` và `aᵢ = zᵢ·sᵢ⁻¹`. Ràng buộc "bit cao của `kᵢ` bằng 0" trở thành `0 ≤ kᵢ < 2^(bitlen(n)−b)`, tức là `kᵢ` nhỏ hơn `n` một nhân tử `2^b`.

Cách giải được dùng trong đồ án là xây dựng một lattice từ các bất phương trình này, dùng **Kannan embedding** để đưa bài toán tìm vector ngắn về bài toán tìm vector gần nhất, nhân toạ độ với `n` để giữ mọi thứ nguyên, và rút gọn bằng **LLL**. Với `m` chữ ký, số chiều của lattice là `m + 2`. Điều kiện thành công về trực giác là tổng số bit rò rỉ `m·b` phải vượt quá `bitlen(n)`: ví dụ với `b = 8` trên secp256k1 (`bitlen(n) = 256`), cần khoảng `256/8 = 32` chữ ký trở lên; lưới E05 của đồ án (mục 4.2.3, `evidence/track-e/20261219T033612Z/sweep.json`) cho thấy 24 chữ ký (192 bit rò) thất bại và 40 chữ ký (320 bit rò) thành công, đúng như dự đoán.

Một cải tiến quan trọng được áp dụng ở Track E+ là **recentering**: thay vì ràng buộc `0 ≤ kᵢ < B`, ta viết `kᵢ − B/2 ∈ [−B/2, B/2)`, tức dịch tâm của khoảng về 0. Điều này thu nhỏ bán kính mục tiêu đi một nửa, tương đương với việc có thêm khoảng một bit bias, và trong thực nghiệm nó đủ để LLL đơn thuần giải được các ca biên mà trước đó phải dùng BKZ (và BKZ còn crash trên modulus 256/521 bit). Quyết định bỏ BKZ và lấy recentering làm mặc định được ghi ở ADR 0012.

Ngoài ra, Track E+ còn giải quyết các biến thể rò rỉ khác bằng cách đưa về cùng một phép biến đổi cửa sổ: `msb_zero` (bit cao bằng 0), `msb_known` (bit cao bằng giá trị đã biết), `lsb_known` (bit thấp đã biết, xử lý bằng cách nhân nghịch đảo của `2^w`), `window` (biết cả hai đầu), và một trường hợp tách riêng `linear` (`k₁ = A·k₀ + C` với `A, C` đã biết) giải được bằng **đại số** với hai chữ ký, không phải lattice.

### 2.7 Mô hình work factor hiệu dụng

Để so sánh các kịch bản tấn công trên cùng một thang đo, đồ án dùng mô hình work factor hiệu dụng:

`W_eff = min{ W_ECDLP, W_curve, W_nonce, W_oracle, W_side-channel, W_fault, W_verifier }`

Mỗi thành phần được biểu diễn dưới dạng **độ dài bit của không gian tìm kiếm** còn lại, hoặc bằng 0 đối với các lối tắt đại số hay vượt chính sách, nơi không cần tìm kiếm khoá nào cả. Ý nghĩa của `min` là: an toàn của một hệ thống bằng thành phần yếu nhất, chứ không bằng thành phần mạnh nhất. Một khoá ECDH trên P-256 có `W_ECDLP ≈ 2^128`, nhưng nếu receiver bỏ kiểm tra điểm thì `W_oracle` rơi xuống mức của oracle.

`W_oracle` phải đọc đúng chiều: CRT ghim `d mod r` cho từng bậc nhỏ, nên phần **còn lại** phải tìm là `n` chia cho tích các bậc đã ghim, tức `log2(n) − log2(tích)`. Tích vượt bậc nhóm thì phần còn lại bằng 0 (công thức đóng, giống nonce reuse); tích còn nhỏ hơn nhiều thì vẫn còn vài bit phải dò. Trong nhánh P-256 thật của đồ án, 19 bậc nhỏ chỉ phủ `2^84,118` bit nên `W_oracle` vẫn còn khoảng `2^171,882` ứng viên — nó **không** về 0, và đó chính là lý do solver báo `d = null` (mục 4.1.4).

Mô hình được hiện thực trong `lab/work_factor.py` và cần được đọc đúng phạm vi: đó là **số mô hình** tính từ tham số đại diện, không phải số đo. Ví dụ, hàng B của bảng dùng một đường cong có nhân tử nguyên tố lớn nhất là 257, trong khi đường cong thật dùng cho baseline B trong lab có bậc `65296 = 2⁴·7·11·53`, tức nhân tử lớn nhất là 53. Sự khác biệt này là có chủ đích: bảng minh hoạ **cách tính**, còn các thí nghiệm minh hoạ **cơ chế trên một ca cụ thể**. Tương tự, `W_fault` được khai báo trong công thức nhưng không có thí nghiệm nào trong phạm vi đồ án (fault injection nằm ngoài phạm vi), nên nó không xuất hiện như một hàng riêng trong bảng.

### 2.8 Công cụ thống kê

Ba công cụ thống kê được dùng xuyên suốt, tất cả đều cài đặt thuần Python để không phụ thuộc numpy hay scipy trong CI:

- **Khoảng tin cậy Wilson 95% cho tỉ lệ thành công.** Khi có `k` thành công trên `n` trial với `n` nhỏ (10 seed), khoảng tin cậy Wald chuẩn sẽ cho kết quả vô nghĩa ở `k = 0` hay `k = n` (ví dụ `[0, 0]`). Wilson cho khoảng hợp lệ ở cả hai đầu, ví dụ `0/10 → [0,00; 0,28]` và `10/10 → [0,72; 1,00]`. Đó là lý do bảng sweep của Track E trông "rộng" dù tỉ lệ thành công là 0 hay 1: với 10 seed, không thể khẳng định tỉ lệ thật cao hơn 0,72.
- **Kiểm định Mann–Whitney U** cho sự khác biệt giữa hai phân phối thời gian, kèm **bootstrap** khoảng tin cậy của hiệu số median.
- **Cỡ hiệu ứng** để diễn giải kết quả thay vì chỉ dựa vào p-value.

Nguyên tắc ra quyết định được ghi ở ADR 0010: **cỡ hiệu ứng và khoảng tin cậy trước, p-value sau**. Một kết quả null (không phát hiện khác biệt) không bao giờ được diễn giải là "không có rò rỉ"; nó luôn được báo cáo kèm **giới hạn cảm biến** của phép đo — tức là mức chênh lệch nhỏ nhất mà phép đo có thể phát hiện. Đây là điểm khác biệt giữa "không thấy" và "không có".

### 2.9 Dẫn vào bảng work factor

Bảng dưới đây (mục 2.10) áp dụng mô hình `W_eff` cho bảy kịch bản đại diện A–G, dùng tham số minh hoạ. Cột "thành phần giới hạn" cho biết thành phần nào quyết định mức an toàn trong kịch bản đó, và cột "ghi chú" ghi lại tham số đại diện đã dùng. Cột cuối, "đo thật trong lab", ghép mỗi hàng với phép đo tương ứng; ở bốn hàng mà mô hình và phép đo **lệch nhau** (B, D, E, F), cột này nói rõ lệch ở đâu — đặc biệt hàng E: mô hình là cận dưới thông tin (60 chữ ký × 9 bit đã vượt 521 bit của P-521) trong khi lattice thật chỉ thành công ổn định từ `N ≥ 76`, và hàng F: ngân sách 100 000 vết là giả định của mô hình, còn phép đo của đồ án mới dừng ở mức phát hiện. Cần nhấn mạnh hai điều khi đọc bảng: các con số là **số mô hình**, không phải số đo; và bảy kịch bản không nằm trên cùng một thang đo thực nghiệm — các hàng A, B, C là baseline toán học trên đường cong toy hoặc đường cong cố ý yếu, hàng D và E là các kịch bản có số đo thật trong lab, còn hàng F là kịch bản mà phép đo thật ở mức ~300 ns chưa thực hiện được trên host hiện tại.

### 2.10 Bảng work factor hiệu dụng (W_eff)


`W_eff = min{W_ECDLP, W_curve, W_nonce, W_oracle, W_side-channel, W_fault, W_verifier}`. Bảng dưới là **model estimate** từ tham số đại diện, không phải số đo; số đo nằm ở `evidence/` và `data/public-corpus/`.


| track | kịch bản | W_eff (bits) | thành phần giới hạn | ghi chú | đo thật trong lab |
|---|---|---|---|---|---|
| A | Generic ECDLP on toy32 | 16.0 | W_ECDLP | 2^16 group ops | 20 trial/ô trên toy16/20/24; `docs/experiments/baseline-a.md` tự ghi 20 trial chưa đủ để công bố CI |
| B | Pohlig–Hellman, smooth order | 4.0 | W_curve | largest factor 257 | bậc thật 65 296 = 2⁴·7·11·53 (nhân tử lớn nhất 53, không phải 257) ⇒ Pohlig–Hellman khôi phục trọn khoá |
| C | ECDSA nonce reuse | 0.0 | W_nonce | closed form | đối chứng dương trong D3 (`nonce_reuse`) ⇒ khôi phục bằng công thức đóng, evaluator xác minh |
| D | Invalid-curve CRT oracle | 6.39 | W_oracle | residues 3·7·37 of n=65 357 | 5 bậc 3·7·11·37·53 (tích 452 991 > n) ⇒ khôi phục trọn khoá sau 111 truy vấn; nhánh P-256 thật phủ 2^84,118/256 bit ⇒ `d = null` |
| E | HNP, 60 sigs × 9 bits | 0.0 | W_nonce | lattice dim 62, P-521 | P-521, 9 bit: 0/10 ở N ≤ 64, 1/10 ở N = 68, 10/10 ở N ≥ 76 ⇒ mô hình là cận dưới thông tin, lattice cần nhiều chữ ký hơn |
| F | Timing, 100k traces × 1 bit | 0.0 | W_side-channel | 100k trace budget | chỉ ở mức phát hiện (vòng lặp `evidence/track-f/20261219T033133Z`: 2000 vs 3960 ns; đợt đo bằng chứng `evidence/track-f/20261219T034715Z`: 1960 vs 3960 ns; 200 vết mỗi lớp, probe tổng hợp) ⇒ chưa trích xuất khoá; phép đo ~300 ns trên x86_64 chưa có |
| G | Verifier non-canonical acceptance | 0.0 | W_verifier | policy bypass | 6 fixture lớp gốc + 28 dòng ma trận D5; bản vá chặn 100% fixture không chuẩn, `regressions = []` |


## 3. Mối đe doạ & thất bại triển khai

Phân loại thất bại triển khai: invalid-curve, small-subgroup, biased-nonce, timing, signature malleability.

### 3.1 Mô hình kẻ tấn công

Mỗi track tấn công trong đồ án được gắn với một mô hình kẻ tấn công tường minh, gồm những gì kẻ tấn công **được giả định** và những gì **không**. Việc ghi rõ cả hai vế quan trọng không kém việc mô tả cuộc tấn công: một kết quả "khôi phục được khoá" chỉ có ý nghĩa khi biết kẻ tấn công đã có sẵn những gì.

Với **Track D** (invalid-curve / small-subgroup), kẻ tấn công được giả định có khả năng gửi một điểm công khai tuỳ ý tới receiver đang dùng khoá tĩnh, và quan sát phản hồi thành công hay thất bại của việc giải mã theo mô hình oracle đã mô tả. Kẻ tấn công **không** được giả định đọc trực tiếp `d·P` từ API, và không đọc được bộ nhớ của receiver.

Với **Track E** (rò rỉ nonce), kẻ tấn công thu các chữ ký `(r, s, hash)` công khai của cùng một khoá và biết mô hình rò rỉ (ví dụ 9 bit cao của nonce bằng 0 với PuTTY trên P-521). Kẻ tấn công **không** biết nonce đầy đủ và không biết seed sinh nonce.

Với **Track F** (timing), kẻ tấn công chạy trên cùng host và đo thời gian ký cục bộ bằng bộ đếm đã hiệu chuẩn. Kẻ tấn công **không** đo qua mạng, không đo qua thời gian xác nhận block, và không dùng phân tích công suất hay điện từ.

Với **Track G** (verifier), kẻ tấn công biến đổi byte của một chữ ký hợp lệ (biến thể `S+L`, high-s, DER không chuẩn), phát lại đơn hàng, đổi domain hoặc người nhận. Kẻ tấn công **không** ký được thông điệp mới mà không có khoá.

Với ứng dụng swap nói chung, kẻ tấn công gửi lại đơn hàng, đổi trường sau khi ký, dùng báo giá cũ, dùng token callback, gửi đồng thời; nhưng **không** kiểm soát node EVM, và MEV/front-running nằm ngoài phạm vi.

### 3.2 Năm vùng tin cậy và ranh giới triển khai

Hệ thống được chia thành năm vùng tin cậy, mỗi vùng có một lý do tồn tại riêng và một ranh giới cụ thể:

- **Z1 — Người dùng**: ví EOA trên secp256k1 và ứng dụng web. Khoá bí mật chỉ nằm trong ví; ứng dụng web là mã chạy trong trình duyệt, không đáng tin với khoá. Ứng dụng chỉ đọc cấu hình, khoá công khai của receiver, báo giá và lịch sử đơn hàng, rồi mã hoá envelope và gửi đi; nó không có nút bật hay tắt lỗi.
- **Biên (edge)**: nginx 1.27, cổng 8443. Đây là cổng publish **duy nhất** của stack và mặc định chỉ gắn vào loopback; mọi đường `/api/*` đi qua đây, có TLS, CSP và giới hạn kích thước body.
- **Z2 — Backend**: api, relayer, indexer. Vùng này được coi là **tin cậy một phần**: api đọc được đơn hàng ở dạng rõ và giữ khoá receiver, relayer giữ khoá gas, nhưng không dịch vụ nào có quyền rút token. Hợp đồng Router trên chuỗi không tin backend.
- **Z3 — Chuỗi**: anvil, hợp đồng Router, Pool, hai token lab và faucet. Đây là nguồn sự thật về số dư, nonce đã tiêu và finality; Router tự xác minh lại mọi điều kiện ảnh hưởng tới token.
- **Z5 — Lưu trữ**: PostgreSQL, thư mục bí mật theo profile, corpus và bằng chứng chạy. Mỗi profile có một schema riêng và một thư mục bí mật riêng; thư mục ground truth chỉ evaluator đọc.
- **Z4 — Lab và cấu hình**: file profile, solver của bốn track, probe đo thời gian, adapter CVE và compose. Lỗi mật mã chỉ được bật **lúc triển khai** qua profile, không phải qua tham số API.

Ở mức triển khai, stack compose gồm chín container trên năm mạng (`edge`, `front`, `app`, `rpc`, `lab`), trong đó bốn mạng là internal. Chỉ container `edge` nằm trên mạng `edge` và chỉ nó publish cổng. Mạng `edge` tắt masquerade, nên không container nào có đường ra IPv4 được định tuyến ra ngoài host — đây là thuộc tính định tuyến của mạng compose, không phải chính sách tường lửa của host, và báo cáo ghi đúng như vậy. Mỗi service khai báo mạng tường minh: `api` nằm trên `front + app + rpc`; `relayer` và `indexer` trên `app + rpc`; `lab-runner` trên `lab + rpc` (từ ngày 17/12/2026 đã bỏ mạng `front`); `db` chỉ ở `app` và không publish cổng trong stack; `chain` và `deployer` chỉ ở `rpc`; `dashboard` chỉ ở `lab`. `relayer` được mount **đúng một tệp** khoá gas ở chế độ chỉ đọc, `indexer` không mount bí mật nào, còn `api` chỉ được ghi trong hai thư mục khoá của nó.

Trong phiên 18/12/2026, stack `ecclab-standard` đã được dựng và **chạy thật** với đúng chín container đó, và các thuộc tính mạng nêu trên được kiểm trên container đang chạy: chỉ `edge` publish `127.0.0.1:8443`; `lab-runner` chỉ nằm trên `lab` + `rpc`; `db` chỉ trên `app`; `chain` chỉ trên `rpc`. Mọi service trong `stack.yml`, `db.yml` và `edge.yml` đều khai báo `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges` và tmpfs tối thiểu, nên lần chạy này đã bao gồm phần hardening container bổ sung từ phiên 17/12.

Sơ đồ triển khai đầy đủ (container × mạng, cổng publish, tệp bí mật, bind mount) được **sinh từ chính ba file compose** mà Makefile đưa cho `docker compose`, bởi `lab/reporting/topology.py`. Nhờ vậy, khi compose thay đổi mà sơ đồ không đổi, test sẽ báo lỗi. Tương tự, bảng "control ↔ điểm thực thi" là dữ liệu trong `lab/reporting/control_map.py`, và test kiểm tra rằng mỗi ô trích dẫn của bảng còn tồn tại trong mã nguồn, và rằng mỗi profile lỗi tắt **đúng một** control như bảng khai báo.

### 3.3 Sáu profile và bảy control

Một profile là **một file tham số** duy nhất mà operator chỉnh để bật hoặc tắt một lỗi. Sáu profile tồn tại trong `deploy/profiles/`: `standard` và `fixed` (không tắt control nào), cùng bốn profile lỗi, mỗi cái tắt đúng một control:

| Profile | Control bị tắt | Track | Nhãn khi tấn công | Nhãn ở `fixed` |
|---|---|---|---|---|
| `D_missing_validation` | `SEC-C01` — kiểm tra điểm đầu vào của receiver ECDH | D | `recovered` | `blocked` |
| `E_nonce_bias` | `SEC-N01` — nonce ký xác định, không thiên lệch | E | `recovered` | `blocked` |
| `F_vulnerable_build` | `SEC-F01` — bản dựng constant-time | F | `detected` | `not_detected` |
| `G_weak_policy` | `SEC-V01` — chính sách verifier (low-s theo profile; kiểm tra miền `r, s` luôn bật) | G | `accepted_invalid` | `enforced` |

Ba control **không bao giờ** được tắt bởi bất kỳ profile nào: `SEC-L01` (nonce đơn hàng theo owner và domain EIP-712 ở hợp đồng Router), `SEC-E01` (toàn vẹn bằng chứng: manifest có băm SHA-256, phát hiện can thiệp, thư mục ground truth quyền 0700) và `SEC-S01` (bí mật mount theo service; relayer chỉ có một tệp khoá gas chỉ đọc).

Một chi tiết thiết kế đáng nêu là cơ chế **kiểm chéo**: mỗi file profile khai báo danh sách `disabled_controls`, và cả backend lẫn lab đều kiểm tra rằng danh sách khai báo khớp với giá trị suy ra từ các tham số thực tế. Nếu không khớp, tiến trình không khởi động. Nói cách khác, file profile không thể "nói dối" về việc control nào đang tắt. Kiểm chéo còn từ chối hẳn hai profile "nói dối" mà mã không thể thực hiện: `verifier.check_range: false` (primitive khôi phục chữ ký luôn từ chối `r, s` ngoài `[1, n−1]`, nên knob này không tắt được gì) và `signer.nonce: msb_zero` với `zero_msb_bits: 0` (0 bit thiên lệch là nonce tất định, tức `SEC-N01` vẫn bật). Ngoài ra, profile được cố định lúc khởi động: không header hay tham số truy vấn nào đổi được profile, và ứng dụng web chỉ hiển thị trạng thái lỗi ở chế độ chỉ đọc.

Cần ghi nhận trung thực một điểm: `SEC-N01` và `SEC-F01` không được thực thi ở tầng backend hay hợp đồng — backend chỉ **công bố** cấu hình lỗi qua `GET /config`, còn signer bị tấn công và probe đo thời gian nằm trong lab (và ví dev của ứng dụng web đối với Track E). Điều này phù hợp với mô hình "lab nghiên cứu, không phải sản phẩm mật mã thương mại", và nó cũng giải thích vì sao vòng lặp đề bài đo được trên lab mà không cần dựng lại toàn bộ stack cho mọi lần chạy.

### 3.4 Phân loại thất bại triển khai

Năm lớp thất bại triển khai được đồ án tách riêng, mỗi lớp có một mô hình tấn công, một tài sản bị ảnh hưởng và một control tương ứng. Mỗi lớp dưới đây ghi mã CWE của chính phân loại trong báo cáo; ở lớp mà hồ sơ CVE tương ứng giữ một mã khác — vì đó là mã bản ghi NVD liệt kê — báo cáo ghi thêm mã ấy, để hai cách phân loại không bị đọc là mâu thuẫn.

**Lớp 1 — Bỏ kiểm tra điểm đầu vào (invalid-curve).** Receiver ECDH tính `Z = d·P` mà không kiểm tra `P` nằm trên đường cong. Kẻ tấn công gửi điểm nằm trên đường cong khác có bậc mịn, dò từng đồng dư `d mod r`, rồi ghép CRT. Tài sản bị ảnh hưởng là khoá tĩnh của receiver, tức tính bí mật của mọi envelope gửi tới khoá đó — **không** phải khoá ký của ví. Control: `SEC-C01`. Mã CWE: `CWE-20` (improper input validation) — mã mà ba hồ sơ lớp 1 `CVE-2015-7940`, `CVE-2016-9121`, `CVE-2019-9155` cùng giữ (cộng `CVE-2026-26007` ở lớp 2 — tổng cộng bốn hồ sơ dùng `CWE-20`); NVD ghi khác ở cả bốn (xem mục 6.7).

**Lớp 2 — Bỏ kiểm tra nhóm con (small-subgroup).** Điểm nằm trên đường cong nhưng không nằm trong nhóm con bậc nguyên tố; phép nhân vô hướng rò rỉ `d mod r` theo cùng cơ chế. Lớp này chỉ tồn tại khi `h > 1` hoặc khi đường cong là nhị phân (SECT) và thư viện không kiểm tra nhóm con — đúng là trường hợp CVE-2026-26007. Với P-256 (`h = 1`, `n` nguyên tố), kiểm tra phương trình đường cong là đủ; đây là điểm cần được kiểm chứng lại khi đổi đường cong. Control: `SEC-C01` (cùng control, khác biểu hiện). Mã CWE: `CWE-20` (improper input validation) — mã mà hồ sơ CVE-2026-26007 cũng giữ.

**Lớp 3 — Nonce ký bị thiên lệch (biased nonce).** Bộ sinh nonce để lộ một phần thông tin về `k` (bit cao bằng 0, bit thấp đã biết, hoặc quan hệ tuyến tính giữa hai nonce). Kẻ tấn công dùng lattice HNP để khôi phục `d`. Tài sản bị ảnh hưởng là **khoá ký**, tức toàn bộ quyền hạn của ví — khác hẳn lớp 1. Control: `SEC-N01`. Mã CWE của phân loại này: `CWE-330` (insufficiently random values); hồ sơ CVE-2024-31497 giữ `CWE-338` (cryptographic weak PRNG) vì đó là mã bản ghi NVD liệt kê.

**Lớp 4 — Kênh phụ thời gian (timing).** Thời gian thực thi của một thao tác phụ thuộc vào dữ liệu bí mật. Kẻ tấn công đo thời gian để suy ra bit của nonce hoặc của scalar, rồi đưa các bit đó vào bài toán HNP. Tài sản bị ảnh hưởng là khoá lab signer. Control: `SEC-F01`. Mã CWE của phân loại này: `CWE-208` (observable timing discrepancy); hồ sơ CVE-2024-13176 giữ `CWE-385` (covert timing channel) vì đó là mã bản ghi NVD liệt kê.

**Lớp 5 — Chính sách xác minh lỏng (malleability / non-canonical).** Bộ xác minh chấp nhận một biểu diễn chữ ký không chuẩn (high-s, `S ≥ L`, DER sai, độ dài sai). Hệ quả là cùng một thông điệp có nhiều chữ ký "khác nhau" cùng hợp lệ, làm hỏng cơ chế khử trùng lặp và cho phép gây rối. Tài sản bị ảnh hưởng là tính bất khả phủ của đơn hàng và tính đúng của việc khử trùng lặp; **không** phải khoá. Control: `SEC-V01`. Mã CWE: `CWE-347` (improper verification of cryptographic signature) — mã mà hồ sơ CVE-2026-33895 cũng giữ.

Ngoài năm lớp trên, đồ án còn ghi nhận một nhóm rủi ro giao thức và vận hành không phải mật mã: phát lại đơn hàng, đổi trường sau khi ký, sai domain, relayer gửi trùng hoặc gửi lên chuỗi sai, lộ khoá gas, xoay khoá không có cửa sổ chồng lấn, lỗi bị bật nhầm trên môi trường sạch, và API bị lạm dụng làm oracle. Chúng được xử lý bằng các control không bao giờ tắt (`SEC-L01`, `SEC-S01`), bằng hợp đồng Router tự xác minh, và bằng các guard kiến trúc trong CI.

### 3.5 Quy tắc suy luận trung thực

Năm quy tắc suy luận được áp dụng cho mọi phát biểu trong báo cáo này, và chúng quyết định cách các kết quả được diễn giải:

1. **Lộ khoá receiver không đồng nghĩa lộ khoá ví.** Track D phá tính bí mật của kênh envelope; nó không cho phép ký đơn hàng hay chuyển tiền.
2. **Malleability không chứng minh ký được thông điệp mới.** Một chữ ký high-s hợp lệ về mặt toán cho cùng một thông điệp; nó không phải một chữ ký mới. Trong ứng dụng, ở profile `G_weak_policy`, backend chấp nhận high-s nhưng **Router on-chain vẫn từ chối**, nên tác động thật là gây rối đơn hàng đó chứ không phải chi tiêu thay người dùng. Đây là điểm được ghi trung thực trong kịch bản demo.
3. **Phát hiện rò rỉ không chứng minh khôi phục được khoá.** Track F báo cáo hai mức kết luận tách biệt: phát hiện leakage và khôi phục khoá.
4. **Không khôi phục được trong ngân sách không chứng minh cài đặt an toàn.** Một kết quả null luôn đi kèm giới hạn cảm biến.
5. **Khoá đã lộ phải xoay.** Vá bộ ký chỉ chặn rò rỉ tương lai; khoá đã bị lộ từ các chữ ký thiên lệch trong quá khứ vẫn bị lộ. Trường `old_key_still_exposed` trong thí nghiệm bản vá của Track E ghi lại đúng điều này.

### 3.6 Những điểm còn mở của mô hình

Mô hình đe doạ và kiến trúc có một số điểm còn mở, được ghi lại thay vì giấu đi:

- **Forward secrecy**: receiver dùng khoá ECDH tĩnh, nên nếu `d` lộ thì mọi envelope đã chụp được đều giải được. Đề xuất khắc phục là ECDH tạm thời.
- **Chứng chỉ self-signed** ở edge (chỉ phù hợp cho lab); CSP đã bỏ `'unsafe-inline'` khỏi `script-src` và thêm `frame-ancestors`, `base-uri`, `object-src`, nhưng `style-src` vẫn cần `'unsafe-inline'` cho style inline của framework giao diện.
- **Giới hạn tốc độ trong bộ nhớ** của một tiến trình, nên không dùng được khi chạy nhiều bản sao api.
- **MEV / front-running** nằm ngoài phạm vi; biện pháp duy nhất là `minAmountOut` và deadline.
- **Đo thời gian mới thực hiện trên aarch64** (`host_suitable_for_cve_timing = false`); phép đo chuẩn ở mức ~300 ns trên host Linux x86_64 có ghim nhân và tắt turbo chưa thực hiện được ở đây, và báo cáo không suy ra con số nào cho nó.
- **Bằng chứng cô lập mạng thuộc phiên 16/12** (đo trước khi bổ sung hardening container); phiên 18/12 đã dựng và chạy lại stack `ecclab-standard` với đủ hardening, nhưng các phép đo cô lập chi tiết (egress, DNS, tệp bí mật nhìn thấy được) chưa được lặp lại đầy đủ trên stack đã hardening.
- **`relayer` phải nằm trên mạng `app`** để nối được cơ sở dữ liệu; đề xuất tách một mạng `db` riêng để thu hẹp phạm vi kết nối.

Những điểm này không làm thay đổi kết luận của các track, nhưng chúng xác định phạm vi mà các kết luận đó có hiệu lực.

### 3.7 X25519: bộ quy tắc kiểm tra đầu vào riêng

Một điểm rất dễ bị làm sai khi nói về "kiểm tra điểm đầu vào" là áp cùng một bộ quy tắc cho mọi họ đường cong. Đề bài (Master spec IV-D) yêu cầu X25519 phải có **bộ quy tắc riêng, không áp nguyên kiểm tra phương trình Weierstrass**, và bản Revised nhắc lại rằng RFC 7748 cho phép chặn đầu ra toàn 0 bằng so sánh hằng số-thời-gian. Đồ án hiện thực điều đó trong `lab/common/x25519_rules.py` (Montgomery ladder theo RFC 7748 §5, `p = 2^255 − 19`, `a24 = 121665`, thuần Python, không phụ thuộc fpylll), với quyết định thiết kế ghi ở ADR 0013 và bảng đo trong `docs/experiments/x25519.md`.

**Bộ quy tắc.** Mã hoá `u` là 32 byte little-endian và **mask bit cao nhất** của byte cuối; giá trị không chuẩn (`u ≥ p`) **phải được chấp nhận** và xử lý như đã rút gọn modulo `p`, không "validate theo trường". Scalar luôn được clamp (3 bit thấp bằng 0, bit 255 bằng 0, bit 254 bằng 1) trước khi nhân, với một đường xử lý duy nhất cho mọi scalar. Module **không** kiểm tra phương trình đường cong và **không** kiểm bậc điểm: bộ lý do của `validate_u` chỉ gồm `ok | wrong_length | low_order`, không có `off_curve` hay `invalid_subgroup`.

**Hai lớp chặn độc lập.** Lớp (a) là blacklist bảy giá trị `u` bậc thấp đã biết (`0`, `1`, `325606250916557431795983626356110631294008115727848805560023387167927233504`, `39382357235489614581723060781553021112529911719440698176882885853963445705823`, `p − 1`, `p`, `p + 1`), so trên giá trị **đã mask**. Lớp (b) là kiểm tra đầu ra toàn 0 bằng so sánh hằng số-thời-gian (`hmac.compare_digest`). Lớp (b) là lớp quyết định, vì RFC 7748 §6.1 cho phép và §7 ghi nhận nhiều cài đặt không thực hiện nó; blacklist chỉ là lớp tối ưu. Mọi từ chối của phía strict ném cùng một `X25519Rejected` với cùng một thông báo, không kèm thuộc tính cho biết nguyên nhân; `validate_u` chỉ dành cho chẩn đoán nội bộ và test.

**Kết quả đo.** Bảy giá trị `u` bậc thấp với 3 scalar clamp ngẫu nhiên cho **21/21** secret dài 32 byte và toàn 0 ở phía không kiểm tra (legacy), trong khi phía strict từ chối cả bảy. Ba đối chứng (`u = 2`, `u = p − 2`, `u = 9`) không cho secret toàn 0. Quét `u ∈ [0, 300)` cho toàn 0 đúng tại `{0, 1}`; quét **toàn bộ** mã hoá không chuẩn `p + d` với `d ∈ [0, 18]` cho toàn 0 đúng tại `d ∈ {0, 1}` (tức `p` và `p + 1`) — cả hai đều khớp blacklist. `u = 9` có bit cao bật cho `decode_u = 9` và secret **bằng** secret của `u = 9` (mask, không từ chối); `u = p + 9` cho `validate_u = ok` và secret bằng secret của `u = 9`; `u = 2^255` rơi về `decode_u = 0` nên thuộc nhóm bậc thấp; `u` sai độ dài (0, 31, 33 byte) cho `wrong_length`, phía strict `reject` còn phía legacy `error` — tức **không** phải một sự từ chối an toàn.

**Đối chiếu với thư viện chuẩn.** Hai vector tường minh RFC 7748 §5.2, vector lặp sau 1 vòng và sau 1 000 vòng, và vector Diffie–Hellman §6.1 đều khớp; 20 cặp `(k, u)` ngẫu nhiên (seed 20261218) khớp **byte-for-byte** với `cryptography` X25519; với bảy `u` bậc thấp, `cryptography` 50.0.2 ném `ValueError("Error computing shared key.")`. Hai ghi chú trung thực đi kèm: test chỉ khẳng định bất biến bền vững theo phiên bản (với `u` bậc thấp, thư viện chuẩn không bao giờ trả về secret khác 0), còn hành vi `ValueError` là **đo được trên image lab hiện tại**, không phải cam kết API; và vector lặp 1 000 000 vòng của RFC 7748 **không** chạy (quá chậm với ladder thuần Python).

**Bằng chứng không áp kiểm tra Weierstrass.** Năm giá trị `u` nằm trên **twist** (`u ∈ {2, 3, 5, 12, 14}`, tức không tồn tại `v` nào với `v² = u³ + 486662·u² + u`) cho `validate_u = ok`, phía strict `accept` và secret **khác 0** — một phép kiểm tra đường cong kiểu Weierstrass sẽ từ chối chúng. Một kiểm tra tĩnh trên cây cú pháp của module xác nhận nó không import `lab.common.ec`, `lab.common.curves`, `lab.common.invalid_curve`, `lab.common.secp256k1` và không dùng `is_on_curve`, `classify_point`, `point_order`, `small_order_points`.

**Phạm vi và giới hạn.** Thí nghiệm này nằm ở mức **hành vi của API kiểm tra đầu vào**, không phải tấn công và không phục vụ khôi phục khoá; nó không sinh artifact nào trong `data/public-corpus` hay `packages/schemas/fixtures`, và toàn bộ bằng chứng nằm trong `lab/tests/test_x25519_rules.py` (24 hàm test, 25 item khi collect: vector RFC, quét, đối chiếu `cryptography`, kiểm tra tĩnh) cùng bảng đo X03. Ladder tham chiếu **không** constant-time ở mức interpreter (số học bigint của CPython), nên không dùng để đo timing và không dùng cho production; thứ duy nhất thật sự hằng số-thời-gian là phép so sánh all-zero. Tính đầy đủ của blacklist ngoài miền đã quét là lập luận lý thuyết (điểm bậc chia hết cofactor), **không** phải bằng chứng đo. Phạm vi không phủ X448, Ed25519 verify (vẫn dùng pyca/cryptography trong Track G, với quy tắc canonical `S < L` riêng) và mọi đường cong Weierstrass (vẫn dùng `lab/common/invalid_curve.py`).

## 4. Bốn track tấn công (D/E/F/G)

Track D (invalid-curve/subgroup), E (HNP biased nonce), F (timing), G (verifier policy).

### 4.0 Cách đọc các bảng số ở đầu chương

Chương này mô tả bốn track tấn công D/E/F/G. Trước khi đi vào chi tiết, cần đọc đúng ba bảng được sinh ngay dưới đây.

Bảng **tổng hợp run theo track** đếm số run có trong `evidence/run-index.json` — phép chiếu đã commit của `runs/**/manifest.json` mà `evidence/extract_evidence.py` ghi — kèm phân bố theo trạng thái. Bộ tổng hợp chỉ trích các trường trong danh sách cho phép của manifest (`run_id`, `track`, `profile`, `status`, `outcome`, `sample_count`, `controls`, `created_at`, `source_type`, `curve`, `build`, `attack_succeeded`) và **không** bao giờ đưa payload quan sát thô ra báo cáo, nên không khóa bí mật nào có thể lộ qua đường này. Các run có trạng thái thất bại hoặc hết thời gian cũng được liệt kê, không bị ẩn. Cần lưu ý rằng `runs/` bị `.gitignore` và báo cáo không đọc trực tiếp nó: bảng này phản ánh bộ bằng chứng đi kèm repo, nên tái sinh được từ một bản clone sạch.

Bảng **vòng lặp đề bài** (mục 4.0.1) liệt kê các run `cycle` với verdict của chúng. Bảng này được bàn ở mục 4.5.

Bảng **so sánh với mốc công bố** (mục 4.0.2) đặt các con số đã công bố (PuTTY, Minerva, TPM-FAIL) cạnh những gì đồ án có, và nói rõ trường hợp nào so sánh được, trường hợp nào không. Bảng này được bàn ở mục 4.6.

| track | tổng run | theo status |
|---|---|---|
| D | 36 | {'completed': 36} |
| E | 18 | {'completed': 18} |
| F | 18 | {'completed': 18} |
| G | 18 | {'completed': 18} |


### 4.0.1 Vòng lặp đề bài: tấn công → đổi parameter → tấn công lại


Mỗi profile là **một file parameter** (`deploy/profiles/<profile>.yaml`). Tấn công giữ nguyên (solver, corpus, seed, ngân sách) ở cả hai lần; khác biệt chỉ đến từ parameter. `make cycle TRACK=D` chạy cả vòng và chấm: `fixed_verified` / `not_fixed` / `attack_never_worked` / `inconclusive`.


| track | run cycle | verdict |
|---|---|---|

| D | D-20261216T084830Z-0ed3fe | fixed_verified |
| D | D-20261216T120034Z-83eb8d | fixed_verified |
| D | D-20261216T120421Z-f2a2e4 | fixed_verified |
| D | D-20261218T101156Z-c868b7 | fixed_verified |
| D | D-20261218T101604Z-5fbcd8 | fixed_verified |
| D | D-20261219T033130Z-3065da | fixed_verified |
| E | E-20261216T084830Z-9396e4 | fixed_verified |
| E | E-20261216T120034Z-262c37 | fixed_verified |
| E | E-20261216T120421Z-1b735a | fixed_verified |
| E | E-20261218T101158Z-026998 | fixed_verified |
| E | E-20261218T101606Z-037b3e | fixed_verified |
| E | E-20261219T033132Z-20464b | fixed_verified |
| F | F-20261216T085522Z-1df51c | fixed_verified |
| F | F-20261216T120035Z-13810b | fixed_verified |
| F | F-20261216T120422Z-32d092 | fixed_verified |
| F | F-20261218T101200Z-213474 | fixed_verified |
| F | F-20261218T101608Z-d38838 | fixed_verified |
| F | F-20261219T033134Z-a944b9 | fixed_verified |
| G | G-20261216T084831Z-daf556 | fixed_verified |
| G | G-20261216T120036Z-2923b3 | fixed_verified |
| G | G-20261216T120423Z-8dc867 | fixed_verified |
| G | G-20261218T101203Z-ae2f04 | fixed_verified |
| G | G-20261218T101610Z-fcfcb5 | fixed_verified |
| G | G-20261219T033136Z-297770 | fixed_verified |


### 4.0.2 So sánh với mốc công bố

Số ở cột 3 **trích từ bản đề xuất** `docs/spec/Proposal_Master_Topic14_ECC_Format_v2.docx` (mục “Bối cảnh học thuật” của Track F, mục 5.1.4 và bảng 8.1); bản đề bài `docs/spec/Topic_14_..._Revised.docx` **không** có các con số này. Chính bản đề xuất ghi ở phần “Ghi chú về nguồn” rằng số liệu Minerva và TPM-FAIL lấy từ bản tóm tắt tìm kiếm và cần đối chiếu với bản gốc; việc đối chiếu ấy đã làm ngày 20/12/2026 và ghi ở mục 10.8 (cả ba con số khớp bản gốc, riêng con số 900 nằm trong bài Minerva chứ không nằm trong bản arXiv của TPM-FAIL). Cột 4–5 nói rõ đồ án này có gì để so và không so được gì.

| mốc công bố | loại rò rỉ | số lượng đã công bố | trong đồ án này | có so sánh được không |
|---|---|---|---|---|
| PuTTY P-521 nonce bias (CVE-2024-31497) | ECDSA P-521, nonce bị bias khi ký | ~60 chữ ký có thể lộ khóa | D3: corpus chữ ký bias 9-bit trên P-521 (synthetic) + D7 dossier CVE-2024-31497 | Không đồng nhất: đồ án không tái hiện PuTTY; chỉ so sánh về **cỡ mẫu** của cơ chế bias nonce |
| Minerva (CVE-2019-14318 và các advisory liên quan) | Timing ECDSA/EdDSA trên smartcard, dịch vụ ký dùng chung | ~500 / 1200 / 2100 chữ ký (mô phỏng / thư viện / smartcard) | Track F: đo timing local, effect size + CI; D6 có trace synthetic và record OpenSSL detection-level (null) | Chỉ so sánh khi cùng leak model và cùng ngưỡng đo; số công bố không dùng làm mục tiêu đạt được |
| TPM-FAIL | Timing trên TPM, tấn công từ mạng | ~40 000 chữ ký; Minerva giảm còn ~900 chữ ký trên cùng bộ dữ liệu TPM-FAIL | Track F: so sánh leak trước/sau vá trên cùng runner | So sánh **chiều hướng** (chênh trước/sau vá trên cùng runner), không so sánh số tuyệt đối |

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

Nguồn: `evidence/track-d/20261219T033549Z/p256_crt_summary.json` — 19 bậc nguyên tố, 680 truy vấn oracle cho mỗi receiver.

| Receiver | Residue ghim | Mơ hồ | Bị từ chối | Modulus phủ | Bit phủ / 256 | `d` (đã biên tập, luôn `null`) |
|---|---:|---:|---:|---|---:|---|
| `vulnerable_full_point` (so sánh cả điểm) | 19/19 | 0 | 0 | `20994620263333847806005330` | 84,118 | `null` |
| `vulnerable_x_only` (đúng hình dạng backend) | 1/19 | 18 | 0 | `2` | 1,0 | `null` |
| `fixed` (bản vá SEC-C01) | 0/19 | 0 | 19 | `1` | 0,0 | `null` |

Cả ba run đều `status = completed`, `outcome = not_recovered`, `d = null`: tích 19 bậc nhỏ là `M ≈ 2^84,118` ≪ `n ≈ 2^256`, nên còn ≈ 2^171,882 ứng viên và khôi phục đầy đủ đòi hỏi modulus ≥ `n`. Ở bản x-only, 18 bậc lẻ cho đúng tập `{d mod r, −d mod r}` — solver **không đoán**; bản vá chặn hoàn toàn — 0 residue, 19/19 bậc bị từ chối **trước** phép nhân vô hướng (`scalar_ops = 0` trong `P256EcdhOracle.metrics()`, có test khoá lại) — nhưng vẫn nhận điểm hợp lệ trên P-256. Số đo đã được kiểm lại độc lập với khoá thật của từng run: mọi hit của bản full-point đúng bằng `d mod r`, và `d mod M` khớp giá trị CRT trong artifact. Đây **không** phải bằng chứng phá được P-256, và receiver là mô hình do repo tự viết (không phải thư viện sản phẩm hay `services/backend` chạy thật). Artifact `p256_crt.json` chứa `d mod M` mà kẻ tấn công thu được nên **không** được sao chép vào `evidence/`; nó nằm trong `runs/` (bị `.gitignore`). Bảng trên được sinh từ `p256_crt_summary.json` — bản tóm tắt đã biên tập mà `evidence/extract_evidence.py` lấy theo danh sách trường cho phép (không giữ residue nào), nên một bản clone sạch tái dựng được bảng này; khi `evidence/` chưa có bản tóm tắt thì generator in dòng báo thiếu thay vì in số. Số liệu chi tiết hơn nằm ở `docs/experiments/track-d.md` §D06. Cache điểm bậc nhỏ `lab/track_d/p256_small_order_points.json` được commit kèm vì dò lại rất đắt (đa thức chia bậc lớn trên từng bậc; đo lại 19/12/2026: 1831,6 s, và bản dò lại khớp từng byte với cache đã commit — log `docs/report/verification/p256-cache-search-2026-12-19.txt`). Muốn phủ đủ 256 bit thì tích các bậc nhỏ phải ≥ `n`, tức cần thêm rất nhiều bậc nữa (mỗi bậc thêm là thêm truy vấn và thêm thời gian dò điểm); kết luận "cơ chế hoạt động" vì vậy không kéo theo kết luận "khai thác được trong thực tế".

#### 4.1.5 Ngân sách truy vấn: tỉ lệ thành công theo Q

Sweep Q trả lời câu hỏi "cần bao nhiêu truy vấn oracle thì cuộc tấn công thành công". Lưới được chốt **trước khi chạy** (`run_d.Q_GRID = [20, 40, 60, 80, 100, 111, 140, 200]`, bao quanh con số 111 mà một lần tấn công đầy đủ cần) chứ không tinh chỉnh sau khi thấy kết quả. Mỗi trial chạy bản lỗi `D_missing_validation` với đúng `Q` truy vấn và ngân sách thời gian 120 s; bản vá không được đo ở đây vì nó không bao giờ khôi phục được khoá. Các run từng trial là scratch (`runtime/d-sweep-q`, bị xoá sau khi chạy) vì chúng chứa scalar thu được; chỉ bảng tổng hợp `sweep_q.json` là bằng chứng.

Nguồn: `evidence/track-d/20261219T033546Z/sweep_q.json` — 10 seed công khai (`1..10`).

| Q (ngân sách truy vấn) | trials | recovered | tỉ lệ | CI 95% (Wilson) |
|---:|---:|---:|---:|---|
| 20 | 10 | 0 | 0,0 | [0,0; 0,2775] |
| 40 | 10 | 0 | 0,0 | [0,0; 0,2775] |
| 60 | 10 | 0 | 0,0 | [0,0; 0,2775] |
| 80 | 10 | 0 | 0,0 | [0,0; 0,2775] |
| 100 | 10 | 0 | 0,0 | [0,0; 0,2775] |
| 111 | 10 | 10 | 1,0 | [0,7225; 1,0] |
| 140 | 10 | 10 | 1,0 | [0,7225; 1,0] |
| 200 | 10 | 10 | 1,0 | [0,7225; 1,0] |

Ô 0/10 cao nhất là Q = 100 (CI Wilson 95% [0,0; 0,2775]) và ô 10/10 thấp nhất là Q = 111 (CI [0,7225; 1,0]): hai khoảng **không** chồng nhau, nên kết luận được khoảng chuyển tiếp nằm giữa hai giá trị Q đó — nhưng bảng không xác định được một ngưỡng chính xác hơn bên trong khoảng.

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

| Đường cong | Mô hình rò rỉ | `m` | Bit rò | Chiều | Thời gian (s) | `δ` (LLL) | `δ` đo (vector ngắn nhất) | `‖hàng khoá‖` (bit) | `δ` hàng khoá | Kết quả |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| secp256k1 | `msb_zero` | 48 | 8 | 50 | 0,3048 | 0,99 | 0,9524 | 505,1 | 0,9804 | thu hồi |
| secp256k1 | `msb_known` | 48 | 8 | 50 | 0,3087 | 0,99 | 0,9524 | 505,1 | 0,9799 | thu hồi |
| secp256k1 | `lsb_known` | 48 | 8 | 50 | 0,3100 | 0,99 | 0,9524 | 505,1 | 0,9804 | thu hồi |
| secp256k1 | `window` (4+4) | 48 | 8 | 50 | 0,3036 | 0,99 | 0,9524 | 505,0 | 0,9793 | thu hồi |
| P-256 | `msb_zero` | 48 | 8 | 50 | 0,3107 | 0,99 | 0,9524 | 505,1 | 0,9804 | thu hồi |
| P-256 | `window` (4+4) | 48 | 8 | 50 | 0,3143 | 0,99 | 0,9524 | 505,0 | 0,9793 | thu hồi |
| P-521 | `msb_zero` | 80 | 9 | 82 | 4,9033 | 0,99 | 0,9716 | 1034,5 | 0,9926 | thu hồi |
| P-521 | `msb_known` | 80 | 9 | 82 | 4,7853 | 0,99 | 0,9716 | 1034,3 | 0,9910 | thu hồi |
| secp256k1 | `msb_zero` | 20 | 4 | 22 | 0,0401 | 0,99 | 1,0003 | — | — | **không** thu hồi |

Hai đại lượng `δ` trong bảng **không cùng nghĩa** và được ghi tách bạch. `δ` (LLL) là *tham số thuật toán*: hệ số Lovász mà `LLL.reduction` của fpylll dùng, đọc từ `LLL.DEFAULT_DELTA` chứ không gõ tay. `δ` đo là *hệ số Hermite gốc của cơ sở sau rút gọn*, tính theo định nghĩa `‖b‖ = δ^dim · det(L)^(1/dim)` với `det(L) = n^(2m+1)·beff²` (công thức này được kiểm bằng định thức tính đúng bằng phép khử Bareiss trên đường cong toy). Ở các ca thu hồi được, vector cơ sở ngắn nhất **không phải** vector khoá mà là vector cấu trúc `±n·beff·e_m` (sinh từ hệ số `d = n`, `e = 0`; có test khoá lại), nên `δ` đo mô tả *cấu trúc lattice* chứ không phải chất lượng LLL, và không so sánh được với con số ~1,02 quen thuộc của lattice ngẫu nhiên. Cột `‖hàng khoá‖` và `δ` hàng khoá mới cho biết vector khoá nằm thấp hơn `det(L)^(1/dim)` bao nhiêu. Dòng cuối là ca **thất bại có chủ đích** (20 chữ ký cho độ thiên lệch 4 bit): không có candidate nào được xác minh, các trường khoá để `null` chứ không điền 0, và `δ` đo được 1,0003 — bảng vì vậy không chỉ gồm các ca đẹp. Điều còn thiếu ở bảng này là đối chiếu độc lập cho chính thời gian, số chiều và `δ` (ví dụ bằng SageMath); các con số trên đều từ `fpylll` và bộ ký của lab. Phép đối chiếu bằng công cụ ngoài ở mục 10.10 chỉ kiểm ứng viên khoá, không đo lại các cột ấy.

#### 4.2.6 Ablation: thành phần nào của chuỗi tấn công quyết định kết quả?

Sweep ở mục 4.2.3 đổi **đầu vào** của cuộc tấn công (độ thiên lệch, số chữ ký) và giữ nguyên pipeline; các control âm đổi **dữ liệu**. Ablation hỏi câu ngược lại: giữ nguyên mọi đầu vào — cùng đường cong, cùng mô hình rò rỉ, cùng số chữ ký, cùng tập seed — rồi **gỡ đúng một thành phần** của chuỗi tấn công lattice và đo lại tỉ lệ thành công. Đây là mục *ablation* trong hàng "Statistics" của bảng phạm vi cao học (mục 14 của bản đề bài Revised) — mục duy nhất trong năm mục của hàng ấy mà đồ án chưa có trước đợt này.

| Biến thể | Thành phần bị gỡ | trials | successes | success_rate | CI 95% (Wilson) | Thời gian (s) |
|---|---|---|---|---|---|---|
| `full` | không gỡ thành phần nào (pipeline đầy đủ — mốc so sánh) | 10 | 10 | 1.00 | [0.7225, 1.0000] | 13.79 |
| `no_cvp` | bước làm tròn Babai CVP (nearest-plane) trên cơ sở LLL | 10 | 0 | 0.00 | [0.0000, 0.2775] | 1.72 |
| `no_lll` | bước rút gọn LLL (dùng cơ sở thô) | 10 | 0 | 0.00 | [0.0000, 0.2775] | 1.94 |
| `wrong_scale` | hằng số tỉ lệ S của lattice (nhân đôi: S = 2n) | 10 | 10 | 1.00 | [0.7225, 1.0000] | 13.36 |
| `wrong_scale_dropped` | hằng số tỉ lệ S của lattice (bỏ hẳn: S = 1) | 10 | 0 | 0.00 | [0.0000, 0.2775] | 3.13 |
| `wrong_bound` | sai số bit chưa biết (giả định biết 4 bit, thật là 8) | 10 | 0 | 0.00 | [0.0000, 0.2775] | 32.41 |
| `half_signatures` | một nửa số chữ ký (N/2) | 10 | 0 | 0.00 | [0.0000, 0.2775] | 4.10 |

Nguồn: `docs/experiments/data/track-e-ablation-2026-12-20.json` (sinh bởi `python -m lab.track_e.ablation`, chạy lúc `2026-12-20T03:04:06+00:00`). Cấu hình: đường cong `secp256k1`, mô hình rò rỉ `msb_known`, 8 bit nonce đã biết, 40 chữ ký, 10 seed, lattice chiều 41. `seconds` là tổng thời gian bước giải qua mọi lần chạy, không gồm bước kiểm chứng `d·G == Q`.
Ghi chú: dữ liệu tổng hợp trong phòng lab; KHÔNG phải bằng chứng tái hiện CVE.
Đối chiếu trên cùng dữ liệu: `lab.track_e.lattice.recover_hnp (nhúng Kannan + LLL, có recentering)` thu hồi được 10/10 lần.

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

## 5. Baseline A/B/C

Baseline A (ECDLP toy), B (weak curve Pohlig–Hellman), C (nonce reuse).

### 5.1 Baseline A — ECDLP trên đường cong toy

#### 5.1.1 Mục đích và cấu hình

Baseline A không phải là một cuộc tấn công vào đường cong chuẩn; nó là **phép kiểm tra toàn bộ đường ống** target → solver → evaluator → manifest, đồng thời đo lại đường cong chi phí tổng quát `O(√n)`.

Cấu hình: ba đường cong `toy16`, `toy20`, `toy24` lấy từ corpus D1 (đều có bậc nguyên tố và `h = 1`); hai solver là BSGS và Pollard rho (phân hoạch ba nhánh, phát hiện chu trình Floyd); 20 trial cho mỗi ô; khoá được sinh bằng bộ sinh số ngẫu nhiên mật mã trong target, còn seed công khai chỉ điều khiển solver; ngân sách 300 giây mỗi run. Host đo là Apple M1 chạy macOS với Python 3.12.16. Dữ liệu thô nằm ở `docs/experiments/data/baseline-a-20261202T032300Z.csv`; thư mục run tương ứng nằm dưới `runs/` và không được đưa lên Git.

#### 5.1.2 Kết quả

| Số bit của p | Solver | Khôi phục | Median số phép nhóm | Tỉ số so với cỡ trước |
|---|---|---|---|---|
| 16 | BSGS | 20/20 | 418,5 | — |
| 20 | BSGS | 20/20 | 1208,5 | 2,89 |
| 24 | BSGS | 20/20 | 4924,5 | 4,07 |
| 16 | rho | 20/20 | 816 | — |
| 20 | rho | 20/20 | 2688 | 3,29 |
| 24 | rho | 20/20 | 12817,5 | 4,77 |

Kết luận: mỗi khi `p` tăng 4 bit, số phép nhóm tăng khoảng 3–5 lần, phù hợp với hệ số `√16 = 4` của thuật toán tổng quát. Mọi ứng viên đều được evaluator xác minh độc lập bằng `d·G = Q` và fingerprint khoá.

Ba giới hạn của baseline A cần được nêu rõ. Thứ nhất, kết quả **không ngoại suy** sang P-256, secp256k1 hay P-521, nơi ECDLP tổng quát cần khoảng `2^128` phép nhóm. Thứ hai, `toy16` có `n ≈ 2^15,8`, nên tỉ số 16→20 lệch khỏi 4; thời gian chạy solver (~0,08 s) bị chi phối bởi chi phí khởi động Python, vì vậy việc so sánh được làm bằng **số phép nhóm**, không bằng giây. Thứ ba, 20 trial mỗi ô chưa đủ để công bố khoảng tin cậy; một sweep chính thức cho báo cáo cần nhiều trial hơn.

#### 5.1.3 Corpus D2: bốn cột đo được trong container

Corpus D2 (`data/public-corpus/D2/ecdlp-benchmarks.json`) lưu lại 120 dòng trial (6 ô × 20 trial) từ đúng lần chạy baseline A, kèm 6 dòng tổng hợp và metadata đo. Trong phiên 18/12/2026 (ghi trong `docs/experiments/corpus.md`), corpus này được bổ sung bốn cột đo.

**Cột `cpu_cycles` đã đo được.** Trước đây cột này `null` vì `perf_event_open(CPU_CYCLES)` bị từ chối (`errno 1 EPERM`, `kernel.perf_event_paranoid = 4`). Container đo của lần tái sinh 18/12/2026 chạy bằng `--user 0:0 --cap-add PERFMON`: Docker không cấp capability hiệu dụng cho user không phải root (thử `--user 1001:1001 --cap-add PERFMON` vẫn nhận `errno 13 EACCES`), nên bộ đếm chỉ mở được khi tiến trình là root trong container. Bộ đếm là `perf_event_open(PERF_COUNT_HW_CPU_CYCLES)` trên chính thread gọi solver của tiến trình con cô lập, với `exclude_kernel | exclude_hv`; `measurement.cpu_cycles_counter` ghi đủ `type`, `scope` và `requires`.

Hai kiểm tra chéo cho thấy đây là chu kỳ CPU thật chứ không phải bộ đếm thời gian. Tỉ số `cpu_cycles / cpu_seconds` của cả 120 dòng nằm trong 2,66–2,98 GHz (median 2,93 GHz), và tỉ số `timer_ticks / cpu_cycles` có median 0,008489, tức 25 MHz ÷ 0,008489 ≈ 2,945 GHz — xấp xỉ tần số suy ra từ chính tỉ số `cpu_cycles / cpu_seconds` (median 2,930 GHz), hai cách ước lượng lệch nhau ≈ 0,52 %. Đây là phép kiểm tra xấp xỉ giữa hai bộ đếm độc lập đo quanh cùng một lời gọi solver, không phải một đẳng thức. Nếu container đo không có `CAP_PERFMON`, đoạn mã **không** ước lượng: cột quay về `null` kèm lý do `EPERM` nguyên văn, và `null` vẫn có nghĩa là **chưa đo**, không phải bằng 0. Trường `measurement.cpu_cycles` ở mức corpus vẫn `null`, kèm lý do tường minh: corpus không định nghĩa một con số chu kỳ tổng hợp — các giá trị đo nằm ở từng dòng và ở `summary.median_cpu_cycles`.

**Bốn cột được đo thật cho đúng 120 ô**, mỗi ô trong **một tiến trình Python riêng** (`lab/corpus/d2_benchmark.py --measure-cell`), vì `ru_maxrss` là mốc cao nhất của cả tiến trình nên không thể quy cho từng ô nếu chạy chung:

- `cpu_cycles` — `perf_event_open(PERF_COUNT_HW_CPU_CYCLES)` quanh lời gọi solver (thread gọi, loại trừ thời gian kernel và hypervisor), đo trong container có `CAP_PERFMON`;
- `cpu_seconds` — `resource.getrusage(RUSAGE_SELF)` (user + sys) quanh lời gọi solver, kèm `cpu_user_seconds` và `cpu_sys_seconds`;
- `memory_bytes` — `ru_maxrss` (peak RSS) của tiến trình solver cô lập sau lời gọi solver, với `memory_baseline_bytes` là cùng mốc đó **ngay trước** lời gọi;
- `timer_ticks` — `cntvct_el0` ở 25 MHz quanh lời gọi solver; metadata ghi rõ đây là bộ đếm thời gian tần số cố định, **không phải** chu kỳ CPU (`is_cpu_cycles = false`).

| curve | thuật toán | median `operations` (lịch sử) | median `cpu_cycles` (đo 18/12) | median `cpu_seconds` | median `timer_ticks` | `container_success_rate` |
|---|---|---|---|---|---|---|
| toy16 | BSGS | 418,5 | 1 585 446,5 | 0,0005655 | 13 807 | 1,0 |
| toy16 | rho | 816,0 | 4 845 052,5 | 0,0016675 | 41 355 | 1,0 |
| toy20 | BSGS | 1 208,5 | 5 563 518,5 | 0,0019170 | 47 648 | 1,0 |
| toy20 | rho | 2 688,0 | 14 472 636 | 0,0049165 | 122 549,5 | 1,0 |
| toy24 | BSGS | 4 924,5 | 24 463 976 | 0,0083145 | 207 149 | 1,0 |
| toy24 | rho | 12 817,5 | 88 163 628,5 | 0,0296665 | 741 490,5 | 1,0 |

Bốn giới hạn của các cột mới cần được nói thẳng. Thứ nhất, `memory_bytes` nằm trong khoảng 26 423 296 – 26 722 304 byte và **bằng đúng `memory_baseline_bytes` ở cả 120 dòng** (chênh lệch lớn nhất bằng 0): trên các đường cong toy này, BSGS và rho không đẩy mốc RSS của tiến trình lên trên mức interpreter cộng phần import `lab`. Đây là phép đo trung thực của *peak RSS của tiến trình solver*, **không** phải của riêng phần cấp phát của thuật toán; muốn tách phần đó thì phải đo bằng `tracemalloc` trong một lượt chạy riêng, và việc này chưa làm. Thứ hai, `operations` và `wall_time_s` **không** bị đo lại — chúng là lần chạy baseline A đã commit trên Apple M1; `container_operations` là số phép toán nhóm của lần chạy lại trong container trên một khoá khác (`sha256("D2|curve|algorithm|trial")`), nên hai con số khác nhau là đúng. Thứ ba, `cpu_cycles`, `cpu_seconds`, `timer_ticks` và `memory_bytes` thay đổi giữa các lần chạy: chúng là phép đo, không phải vector tái lập bit-for-bit. Thứ tư, `cpu_cycles` là chu kỳ của **host aarch64 này** (PMU của ARM), không phải của x86_64, và container đo của lần tái sinh này chạy bằng root kèm `CAP_PERFMON` — khác với container không đặc quyền dùng cho phần còn lại của lab; lệnh và log thô nằm ở `docs/report/verification/d2-cpu-cycles-2026-12-18.txt`.

Metadata cũng ghi rõ những điều dễ bị hiểu sai:

- Bộ đếm dùng trong các dòng lịch sử là **đồng hồ thời gian thực đơn điệu của Python** (giây), không phải bộ đếm chu kỳ CPU.
- Solver vét cạn (`lab/baselines/ecdlp/exhaustive.py`) **tồn tại** và được khai báo trong `solver_implementations`, nhưng **không** thuộc 120 dòng lịch sử; nó chỉ dùng cho kiểm thử hồi quy cực nhỏ.
- Các đường cong chuẩn (P-256, secp256k1) **cố ý không được benchmark**: ECDLP tổng quát trên chúng cần khoảng `2^128` phép nhóm, và không tồn tại phiên bản "cỡ nhỏ" trung thực nào của một đường cong chuẩn — một dòng như vậy chỉ có thể là phép tính không thể chạy, hoặc một đường cong toy đội tên đường cong chuẩn.

Một điểm trung thực khác: `operations` và `wall_time_s` đến từ Apple M1, còn `cpu_seconds`, `timer_ticks`, `memory_bytes` đến từ container Linux aarch64; các thí nghiệm Track F cũng đo trên host Linux aarch64 nhưng với probe và workload khác. Báo cáo không so sánh thời gian giữa các host khác nhau.

### 5.2 Baseline B — Pohlig–Hellman trên đường cong bậc mịn

Baseline B minh hoạ trường hợp đường cong có cấu trúc: bậc nhóm mịn cho phép phân rã ECDLP thành nhiều bài toán con nhỏ.

Đường cong dùng là `y² = x³ + 2x + 6` trên `F_65519`, có bậc `65296 = 2⁴·7·11·53` và điểm sinh `(1, 3)`. Thuật toán Pohlig–Hellman đưa bài toán về một bài toán logarit rời rạc nhỏ trong mỗi nhân tử luỹ thừa nguyên tố (thông qua việc nhân điểm sinh với cofactor tương ứng), giải từng bài toán con bằng BSGS, rồi ghép các đồng dư bằng CRT. Kết quả được xác minh độc lập bằng `d·G = Q`.

Điểm đáng chú ý của baseline B đối với đề tài là **control kiểm tra miền**: cùng một đường cong, một receiver đã vá thực hiện bước kiểm tra điểm trước khi nhân vô hướng và từ chối mọi điểm không hợp lệ. Baseline B vì vậy đóng vai trò cầu nối giữa toán học (Pohlig–Hellman) và lớp lỗi cài đặt (invalid-curve) của Track D: cùng một hiện tượng, nhìn từ hai phía.

Cần phân biệt rõ con số trong bảng work factor và con số trong thí nghiệm. Hàng B của bảng `W_eff` dùng tham số đại diện có nhân tử nguyên tố lớn nhất là 257, trong khi đường cong thật của baseline B có nhân tử lớn nhất là 53. Bảng minh hoạ cách tính `W_curve`; thí nghiệm minh hoạ cơ chế trên một ca cụ thể.

### 5.3 Baseline C — tái sử dụng nonce ECDSA

Baseline C là trường hợp đơn giản nhất và cũng là trường hợp nguy hiểm nhất trong thực tế: hai chữ ký ECDSA dùng chung một nonce `k`.

Từ `s₁ = k⁻¹(z₁ + r·d)` và `s₂ = k⁻¹(z₂ + r·d)` với cùng `r`, trừ vế theo vế ta được `k = (z₁ − z₂)·(s₁ − s₂)⁻¹ mod n`, và do đó `d = r⁻¹·(s₁·k − z₁) mod n`. Không có tìm kiếm, không có lattice, không có thống kê: đây là một công thức đóng, và `W_nonce = 0` trong mô hình work factor.

Baseline C cũng kiểm tra trường hợp đối chứng: với hai chữ ký dùng nonce **khác nhau**, công thức không áp dụng được và không có kết quả nào được báo cáo. Điều này quan trọng vì nó định nghĩa chính xác điều kiện kích hoạt của lỗi: chỉ cần một lần trùng nonce là khoá coi như đã lộ.

Trong taxonomy của Track E, mô hình tái sử dụng nonce được tách riêng khỏi bốn mô hình rò rỉ từng phần, vì nó thuộc về đại số chứ không thuộc về lattice.

### 5.4 Ý nghĩa của các baseline đối với các track

Ba baseline đóng bốn vai trò khác nhau trong cấu trúc của đồ án.

**Kiểm chứng đường ống.** Baseline A là lần đầu tiên toàn bộ dây chuyền target → solver → evaluator → manifest chạy trọn vẹn, với khoá sinh bằng bộ sinh số ngẫu nhiên mật mã trong target, seed công khai chỉ điều khiển solver, và evaluator xác minh bằng toán. Nếu dây chuyền này sai, mọi kết quả về sau đều vô nghĩa.

**Kiểm chứng lý thuyết.** Baseline A đo lại đường cong `O(√n)` và thấy hệ số tăng 3–5 lần cho mỗi 4 bit, đúng với `√16 = 4`. Đây là một kiểm tra rằng phép đếm phép nhóm phản ánh đúng thuật toán.

**Đối chứng âm và đối chứng dương.** Baseline C cung cấp một ca "lỗi rõ ràng" (`W = 0`), còn baseline B cung cấp một ca "đường cong yếu" (`W_curve` nhỏ). Cả hai đều đối lập với các ca trên đường cong chuẩn, nơi `W_ECDLP` ở mức 128 bit.

**Neo cho việc diễn giải.** Khi đọc kết quả của bốn track, ba baseline cho một thang đo trực quan: từ công thức đóng (C), tới phân rã nhóm con (B), tới tìm kiếm tổng quát (A), rồi tới các lớp lỗi cài đặt (D/E/F/G). Mỗi bước trên thang đo này ứng với một thành phần khác nhau trong mô hình `W_eff`.

Điều các baseline **không** làm được cũng cần được nói rõ: chúng không cung cấp bằng chứng nào về độ an toàn của đường cong chuẩn, không cung cấp số đo nào về thời gian thực thi có ý nghĩa vật lý, và không thay thế được các thí nghiệm trên target thật. Chúng là điều kiện cần, không phải điều kiện đủ.

## 6. CVE lịch sử (7 CVE)

Danh sách 7 CVE lịch sử với trạng thái thực và so sánh vulnerable/fixed.

### 6.0 Đọc hai bảng ở đầu chương

Chương này bàn về 7 hồ sơ CVE lịch sử. Hai bảng được sinh ngay dưới đây cần được đọc theo cách sau.

Bảng **trạng thái** đếm số hồ sơ theo từng trạng thái và lấy số liệu từ chính các dossier trên đĩa (`data/public-corpus/D7/*.json`), không từ hằng số nào trong mã. Bảng **so sánh vulnerable/fixed** (mục 6.0.1) dựng hai cột "vulnerable" và "fixed" từ trường `attempt.observed` và `attempt.control_fixed` của từng dossier; ở những hồ sơ không có quan sát trực tiếp, cột tương ứng ghi `n/a` và cột ghi chú nêu lý do trung thực.

Bốn trạng thái hiện tại là: `reproduced` (3 hồ sơ), `partially_reproduced` (3), `literature_only` (0) và `blocked` (1); một trạng thái mang số 0 nghĩa là không còn hồ sơ nào ở trạng thái ấy. Không hồ sơ nào được gắn trạng thái `reproduced` mà không có quan sát hành vi lỗi thật trên thành phần thật.

| trạng thái | số CVE |
|---|---|
| blocked | 1 |
| literature_only | 0 |
| partially_reproduced | 3 |
| reproduced | 3 |

Tổng: 7 CVE.


### 6.0.1 So sánh vulnerable/fixed

| CVE | thành phần | trạng thái | vulnerable | fixed | ghi chú |
|---|---|---|---|---|---|
| CVE-2015-7940 | bouncycastle (bcprov-jdk15) | reproduced | 1.50: nhận điểm off-curve, ECDH ra secret 251 bit | 1.51: từ chối (Invalid point) | n/a |
| CVE-2016-9121 | go-jose (gopkg.in/square/go-jose.v1) | partially_reproduced | v1.0.3: KHÔNG từ chối epk off-curve (outcome `stdlib_backstop`) | 1.0.4: từ chối epk off-curve ở bước `parse` (outcome `jose_rejected`) | bản lỗi dừng ở `stdlib_backstop`: panic: "crypto/elliptic: ScalarMult was called on an invalid point" |
| CVE-2024-31497 | PuTTY | partially_reproduced | P-521 nonce 9-bit bias, 80 chữ ký, lattice dim 82 (LLL, recentered); khôi phục khóa = True | n/a | `class_synthetic` trên P-521: không dựng binary PuTTY nên không đo được control_fixed; bản vá theo advisory là 0.81 |
| CVE-2024-13176 | OpenSSL | blocked | n/a | n/a | blocked — real OpenSSL 3.0.15 3 Sep 2024 vs OpenSSL 3.0.16 11 Feb 2025 timed at detection level (counter arm_cntvct_el0, 3000 signatures/build): median 5 157 560 ns vs 5 152 320 ns, detectable=false; exceeds_tick=true (5 240 ns > 40 ns/tick), p10_p90_disjoint=false; host_suitable_for_cve_timing=false (needs Linux x86_64, core pinning, turbo off); key extraction not attempted — blocked from reproduction. |
| CVE-2026-26007 | pyca/cryptography | reproduced | 45.0.0: nhận điểm bậc 2 ngoài nhóm con trên SECT163K1,SECT233K1,SECT571K1; ECDH lộ chẵn/lẻ khoá riêng (SECT163K1,SECT233K1,SECT571K1); giả mạo ECDSA (SECT163K1,SECT233K1,SECT571K1) | 46.0.5: từ chối điểm bậc 2 trên mọi đường cong (`ValueError: Invalid EC key (key out of range, infinity, etc.)`) | `real_build`: đo trên binary thật, đủ cả hai tác động đã nêu (rò rỉ bit khoá và giả mạo ECDSA) |
| CVE-2026-33895 | node-forge | reproduced | 1.3.3: nhận cả chữ ký hợp lệ và biến thể S+L | 1.4.0: từ chối biến thể S+L, vẫn nhận chữ ký hợp lệ | n/a |
| CVE-2019-9155 | OpenPGP.js | partially_reproduced | 4.2.0: nhận điểm off-curve bậc 3,5,7,11,13, lộ `d mod r` cho từng bậc | 4.3.0: từ chối mọi điểm off-curve (`Invalid elliptic public key`) | `real_build`: đo được oracle residue (tích bậc 15015), KHÔNG khôi phục trọn khóa |

### 6.1 Phạm vi, provenance và quy tắc trạng thái

#### 6.1.1 Sáu hay bảy CVE

Đề xuất cao học (bản Master) liệt kê sáu CVE; bản Revised bổ sung CVE-2019-9155. Repo hiện có 7 dossier, và `docs/spec/README.md` ghi rõ quy tắc ưu tiên khi hai bản khác nhau: phạm vi cao học theo bản Master, còn schema corpus, metrics và checklist nghiệm thu theo bản Revised. Việc thêm một hồ sơ vào corpus không làm thay đổi phạm vi cao học; nó chỉ làm cho bảng provenance đầy đủ hơn.

#### 6.1.2 Provenance từ advisory gốc

Phiên bản bị ảnh hưởng và phiên bản đã vá của từng CVE được lấy từ advisory gốc (NVD, CERT, vendor), **không** lấy từ đề xuất. Một đính chính quan trọng đã được thực hiện: go-jose vá ở **1.0.4**, không phải 1.0.5 như đề xuất ghi — con số 1.0.5 là phiên bản đóng gói của Debian, không phải ranh giới vá của thư viện. Bảy hồ sơ đã được đối chiếu lại với bản ghi NVD ngày 19/12/2026 (mục 6.7).

Bảng provenance (rút gọn từ `docs/experiments/track-h.md`):

| CVE | Thành phần | Bị ảnh hưởng | Đã vá | Lớp lỗi | Track |
|---|---|---|---|---|---|
| CVE-2015-7940 | Bouncy Castle `bcprov-jdk15` (Java) | ≤ 1.50 | 1.51 | ECDH invalid-curve → lộ khoá | D |
| CVE-2016-9121 | go-jose v1 (Go) | < 1.0.4 | 1.0.4 | ECDH-ES không kiểm tra đường cong | D |
| CVE-2024-31497 | PuTTY (C) | 0.68–0.80 | 0.81 | nonce P-521 thiên lệch 9 bit | E |
| CVE-2024-13176 | OpenSSL (C) | 1.0.2 < 1.0.2zl · 1.1.1 < 1.1.1zb · 3.0.0 < 3.0.16 · 3.1.0 < 3.1.8 · 3.2.0 < 3.2.4 · 3.3.0 < 3.3.3 · 3.4.0 < 3.4.1 | 1.0.2zl, 1.1.1zb, 3.0.16, 3.1.8, 3.2.4, 3.3.3, 3.4.1 | timing ECDSA ~300 ns | F |
| CVE-2026-26007 | pyca/cryptography (Python) | < 46.0.5 | 46.0.5 | thiếu kiểm tra nhóm con cho SECT | D |
| CVE-2026-33895 | node-forge (JS) | 0.7.4–1.3.3 | 1.4.0 | Ed25519 chấp nhận `S ≥ L` | G |
| CVE-2019-9155 | OpenPGP.js (JS) | ≤ 4.2.0 (NVD) | 4.3.0 (OSV `GHSA-77jf-fjjf-xcww`; NVD không nêu bản vá) | ECDH invalid-curve + phản hồi giải mã | D |

#### 6.1.3 Trạng thái được suy ra, không được khẳng định

Trạng thái của mỗi hồ sơ **không** do người viết tự đặt, mà được suy ra bởi một bộ quy tắc (status guard) trong `lab/cve/dossier.py`, theo ADR 0011:

- `reproduced` — dựng được bản thật đúng hoặc tương đương thành phần, và quan sát được đúng hành vi lỗi end-to-end.
- `partially_reproduced` — xác nhận được đường dẫn mã lỗi và ranh giới phiên bản vá, nhưng **không** khai thác trọn vẹn; hoặc tái lập ở mức **class-level synthetic** (không phải binary gốc).
- `literature_only` — không đo, không dựng trên host này.
- `blocked` — đã thử thật nhưng toolchain, mạng hoặc Docker thất bại, **hoặc** host không đủ điều kiện để kết luận (ví dụ đo mức phát hiện ra null, không quan sát được hành vi lỗi).

Ba bất biến được kiểm bằng test: bằng chứng `class_synthetic` **không bao giờ** đạt `reproduced` (bị chặn ở `partially_reproduced`); một lần thử thất bại luôn cho `blocked`; và cờ `partial` của một bản dựng thật chặn ở `partially_reproduced`. Nhờ vậy, báo cáo không thể tự nâng trạng thái bằng cách viết lại văn bản.

Một nguyên tắc vận hành khác: mã của bên thứ ba là dữ liệu không tin cậy. Việc dựng và chạy diễn ra trong container hoặc trong thư mục cô lập dưới `runtime/cve/` (bị gitignore), và không được `import` từ đó. Bộ test chuẩn không phụ thuộc mạng hay Docker; bằng chứng thật được sinh riêng qua lệnh tái lập có cờ `--live`.

### 6.2 Nhóm `reproduced`

#### 6.2.1 CVE-2015-7940 — Bouncy Castle

Hồ sơ ghi bậc bằng chứng `real_build` trên phiên bản 1.50: receiver ECDH **chấp nhận** một điểm không nằm trên đường cong, và bí mật chung thu được có độ dài 251 bit. Bản 1.51 từ chối cùng điểm đó với thông báo "Invalid point". Vì cả hai phía đều được quan sát trên bản dựng thật của thành phần thật, hồ sơ đạt `reproduced`.

Điểm cần chú ý khi diễn giải: độ dài 251 bit của bí mật chung là một **quan sát** về đầu ra ECDH trên điểm lỗi, không phải một phát biểu rằng khoá đã bị khôi phục. Hồ sơ tái lập hành vi lỗi (chấp nhận điểm off-curve), không tuyên bố đã trích xuất khoá của bất kỳ ai.

#### 6.2.2 CVE-2026-33895 — node-forge

Hồ sơ ghi bậc bằng chứng `real_build` trên node-forge 1.3.3: verifier Ed25519 chấp nhận **cả** chữ ký hợp lệ **và** biến thể `S + L` (scalar không chuẩn). Bản 1.4.0 từ chối biến thể `S + L` trong khi vẫn chấp nhận chữ ký hợp lệ. Đây là một quan sát end-to-end trên binary thật, nên hồ sơ đạt `reproduced`.

Tác động được ghi đúng phạm vi: đây là **signature malleability**, tức cùng một thông điệp có nhiều chữ ký hợp lệ khác nhau, dẫn tới việc vượt chính sách khử trùng lặp và phát lại — **không** phải khôi phục khoá. CVE này cũng xuất hiện trong corpus D5 thông qua trường `cve_tag`, nơi đúng một dòng ma trận (fixture `G-ed25519-noncanon-0`) gắn với nó.

#### 6.2.3 CVE-2026-26007 — pyca/cryptography

Lỗi là thiếu kiểm tra nhóm con bậc nguyên tố cho các đường cong nhị phân (SECT). Từ đợt 15 hồ sơ này đạt `reproduced`: witness off-subgroup thật đã được dựng và đo trên binary thật, và cả hai tác động mà hồ sơ nêu đều đo được — nên nó nằm ở nhóm này chứ không còn ở nhóm `partially_reproduced` như trước đây.

- **Witness.** Trên đường cong nhị phân `y^2 + xy = x^3 + a·x^2 + b`, phép nghịch đảo là `-P = (x, x + y)`, nên mọi điểm có `x = 0` đều tự nghịch đảo, tức bậc đúng bằng 2. Ba đường cong Koblitz của SEC 2 mà pyca hỗ trợ (`SECT163K1`, `SECT233K1`, `SECT571K1`) có `b = 1`, nên `P = (0, 1)` thoả phương trình đường cong và là điểm bậc 2 **nằm trên đường cong**. Vì bậc của nhóm con bậc nguyên tố `n` là số nguyên tố lẻ còn hệ số `h` là 2 hoặc 4, điểm ấy nằm **ngoài** nhóm con bậc nguyên tố. Script `lab/cve/reproductions/assets/pyca_sect_witness.py` tự kiểm lại điều đó bằng số học `GF(2^m)` thuần Python — điểm cơ sở `G` do chính OpenSSL trả về phải nằm trên đường cong với đúng bộ tham số ấy — trước khi đo bất cứ thứ gì; bậc của witness cũng do chính script đo (`witness_order_measured`, thử `k·P == O` với `k` tăng dần) chứ không phải hằng số gõ tay.
- **Bản lỗi (pyca/cryptography 45.0.0, OpenSSL 3.4.1).** Cả ba đường nạp khoá công khai — `from_encoded_point`, `EllipticCurvePublicNumbers(...).public_key()` và `load_der_public_key` — đều **nhận** điểm bậc 2, trên cả ba đường cong.
- **Tác động 1 — rò rỉ bit khoá.** ECDH với điểm bậc 2 thành công khi khoá riêng lẻ (bí mật chung là toạ độ x của `P`, tức toàn số 0) và ném lỗi khi khoá riêng chẵn, vì khi ấy `d·P = O`. Đó là một oracle chẵn/lẻ trên khoá riêng, và nó đo được trên cả ba đường cong.
- **Tác động 2 — giả mạo ECDSA trong nhóm con nhỏ.** Với khoá công khai `Q` bậc 2, mọi chữ ký có `u2 = r·s^-1 mod n` chẵn đều cho `u2·Q = O`, nên phép kiểm tra suy biến thành `u1·G = R`; kẻ tấn công tự chọn `k` rồi tính `s = h·k^-1 mod n`. Chữ ký giả được **chính binary 45.0.0** chấp nhận trên cả ba đường cong. Đây là chữ ký giả dưới khoá công khai bậc 2 do kẻ tấn công tự chọn (`Q = (0,1)`), không phải dưới khoá của nạn nhân.
- **Bản vá (46.0.5, OpenSSL 3.5.5).** Cùng probe ấy bị từ chối ngay ở bước dựng khoá công khai với `ValueError: Invalid EC key (key out of range, infinity, etc.)`, nên khoá giả không dựng được và không giả mạo được. Đây là control của phép đối chiếu trước/sau; không có nó thì một lần "nhận" chỉ nói được là probe đã chạy. Đường `load_der_public_key` ghi `not_built` trong log vì bản vá không dựng được DER để mà nạp lại; hai đường nạp còn lại đo được và đều từ chối. **Lưu ý về phép so sánh trước/sau:** bánh xe 46.0.5 đóng gói OpenSSL 3.5.5 còn bánh xe 45.0.0 đóng gói OpenSSL 3.4.1, nên control đổi **hai** biến cùng lúc — phiên bản pyca và phiên bản OpenSSL đi kèm. Phép đo này chứng minh bản dựng 46.0.5 từ chối witness; nó KHÔNG tách riêng được việc từ chối là do bản vá của pyca hay do OpenSSL mới, vì không có lần chạy nào với 46.0.5 trên OpenSSL 3.4.1. Việc gán bản vá cho commit `0eebb9dbb6343d9bc1d91e5a2482ed4e054a6d8c` là theo advisory, không phải kết luận của phép đo này.

Minh hoạ lớp lỗi trên receiver của Track D vẫn được giữ trong hồ sơ — một receiver không kiểm tra nhóm con chấp nhận điểm bậc 3, receiver có kiểm tra thì từ chối; điểm dùng là `(61610, 45872)` (bậc 3) trên đường cong `b' = 1` có bậc nhóm `65268 = 2²·3²·7²·37` — vì nó nối CVE này với Track D. Nhưng nó không còn quyết định trạng thái: trạng thái `reproduced` đến từ bản dựng thật.

Điều này cũng cho thấy vì sao không cần dựng OpenSSL riêng: bánh xe `cryptography` đã đóng gói sẵn OpenSSL có hỗ trợ SECT lẫn số học `GF(2^m)`, nên khoảng trống trước đây nằm ở chỗ chưa ai dựng witness, không phải ở chỗ thiếu công cụ.

### 6.3 Nhóm `partially_reproduced`

#### 6.3.1 CVE-2016-9121 — go-jose

Đây là ca thú vị nhất về mặt trung thực. Ở phiên bản v1.0.3, thư viện go-jose **không từ chối** khoá công khai tạm thời (epk) không nằm trên đường cong đã khai báo — đúng như mô tả của advisory. Tuy nhiên, khi điểm lỗi được chuyển tiếp xuống thư viện chuẩn của Go, `crypto/elliptic` ném panic với thông báo "ScalarMult was called on an invalid point", nên **không có sự rò rỉ âm thầm**. Ở phiên bản v1.0.4, chính go-jose từ chối ở bước phân tích header với thông báo "X/Y are not on declared curve".

Như vậy, đồ án xác nhận được cả hai điều: đường dẫn mã lỗi tồn tại ở lớp thư viện, và bản vá nằm ở đúng ranh giới phiên bản. Nhưng chuỗi khai thác không trọn vẹn vì thư viện chuẩn hiện đại đóng vai trò chốt chặn. Trạng thái `partially_reproduced` là kết luận đúng, và nó minh hoạ rằng một lỗi "thiếu kiểm tra" ở một lớp có thể bị vô hiệu hoá bởi một lớp khác — điều không làm cho lỗi biến mất, nhưng làm thay đổi tác động thực tế.

#### 6.3.2 CVE-2024-31497 — PuTTY trên P-521

Đây là hồ sơ có chất lượng bằng chứng được nâng lên trong quá trình làm đồ án. Ban đầu, việc khôi phục khoá P-521 bị giới hạn bởi chi phí tính toán (compute-bound). Sau khi áp dụng recentering, đồ án **khôi phục được khoá P-521 thật trên đường cong thật**: 80 chữ ký, lattice số chiều 82, rút gọn bằng LLL, có recentering.

Tuy nhiên, trạng thái vẫn là `partially_reproduced`, và đây là một quyết định có chủ đích. Các chữ ký là **synthetic**: đồ án tự tạo độ thiên lệch 9 bit trên nonce, không dựng binary PuTTY. Bộ quy tắc trạng thái chặn bằng chứng `class_synthetic` ở `partially_reproduced`, và hồ sơ ghi rõ điều đó. Nói cách khác, đồ án đã nâng **chất lượng** bằng chứng (từ "chưa khôi phục được" thành "khôi phục được khoá thật trên đường cong thật") mà không nâng **trạng thái** — đúng theo tinh thần trung thực đã ghi ở ADR 0012.

### 6.4 Hồ sơ `blocked` — CVE-2024-13176 (OpenSSL)

Đây là hồ sơ duy nhất ở trạng thái `blocked`, và trạng thái đó phản ánh đúng những gì đã và chưa làm được.

**Điều đã làm**: hai bản dựng thật OpenSSL 3.0.15 (bản lỗi) và 3.0.16 (bản vá) được dựng từ tarball ghim theo SHA-256 trong image `ecclab/openssl`, và được đo ở mức phát hiện: ký ECDSA trên P-521, 3000 chữ ký mỗi bản, bộ đếm phần cứng `cntvct_el0` ở 25 MHz (40 ns mỗi tick), không phải RDTSC. Kết quả: median 5 157 560 ns so với 5 152 320 ns, chênh 5 240 ns (khoảng 0,10%), khoảng p10–p90 chồng lấn, `detectable = false`. Trường `difference.exceeds_tick` của record là `true` (5 240 ns lớn hơn 40 ns mỗi tick), nên kết quả null đến từ `p10_p90_disjoint = false` chứ không phải từ chênh lệch nhỏ hơn một tick. Record **không** có trường `curve`: đường cong P-521 đến từ probe đã sinh ra nó (`lab/track_f/probe/ossl_sign_bench.c`, chú thích dòng 1 và `EVP_EC_gen("P-521")` ở dòng 27). Record đầy đủ nằm ở `data/public-corpus/D6/openssl-cve-2024-13176-timing.json`.

**Điều chưa làm**: chưa thử trích khoá (`key_extraction_attempted = false`, `key_recovered = false`), và phép đo chuẩn ở mức ~300 ns trên host Linux x86_64 có ghim nhân và tắt turbo chưa được thực hiện: <!-- PENDING:track-f-x86-64-pinned -->.

**Vì sao là `blocked` chứ không phải `literature_only`**: hồ sơ này đã được đồng bộ với record D6 vào ngày 17/12/2026. Trước đó, dossier ghi `literature_only` trong khi D6 đã có record đo thật — một mâu thuẫn được đánh giá độc lập phát hiện. Trạng thái `blocked` phản ánh chính xác hơn: đồ án **đã thử thật**, nhưng host không đủ điều kiện để kết luận, và không quan sát được hành vi lỗi. Theo bộ quy tắc trạng thái, một lần thử không quan sát được hành vi lỗi không bao giờ được nâng lên `reproduced` hay `partially_reproduced`.

Cần nhấn mạnh điều báo cáo **không** nói: kết quả null ở mức phát hiện không phải bằng chứng rằng CVE-2024-13176 không tồn tại hay không quan sát được. Nó chỉ nói rằng trên host aarch64 với bộ đếm 40 ns, ở mức phát hiện, hai bản dựng không phân biệt được.

### 6.5 Hồ sơ `partially_reproduced` — CVE-2019-9155 (OpenPGP.js)

Từ đợt 14 hồ sơ này **không còn** là `literature_only`: hai bản dựng thật OpenPGP.js 4.2.0 (bản lỗi) và 4.3.0 (bản vá) được cài từ npm trong thư mục làm việc riêng, và `lab/cve/reproductions/openpgp_js.py` chạy trên chúng một oracle residue thật bằng `lab/cve/reproductions/assets/openpgp_invalid_curve.js`. Lớp lỗi là ECDH invalid-curve kết hợp với phản hồi giải mã: thông điệp giả mạo cộng với phản hồi thành công/thất bại tạo thành một oracle thích ứng để khôi phục khoá ECDH.

**Điều đã làm.** Asset dựng một gói Public-Key Encrypted Session Key giả mạo mà điểm tạm `V` nằm trên đường cong P-256 **đã sửa** (cùng `a`, khác `b`) và có bậc nguyên tố nhỏ `r ∈ {3, 5, 7, 11, 13}`; hoành độ `x` của từng điểm là `sha256(label:counter) mod p` nên dựng lại được từ chính log thô (`point_label`, `x_search_counter`). Kẻ tấn công chỉ giữ khoá công khai của nạn nhân: nó tự chọn khoá phiên và bản rõ, rồi bọc khoá phiên ấy bằng KEK suy ra từ `x(k·V)` theo KDF của RFC 6637. Vì `x(k·V) = x((r−k)·V)`, asset bỏ các ứng viên trùng nhau và chỉ thử `⌊(r−1)/2⌋` giá trị `k` cho mỗi bậc — 17 gói ứng viên cho năm bậc. Gói đối chứng dùng một điểm hợp lệ trên P-256 và giải mã được trên **cả hai** bản dựng — nếu nó không giải mã được thì cách dựng gói giả mạo đã hỏng và không probe nào được phép kết luận (`interpret()` trả `false`). Trên 4.2.0 thư viện nhận cả năm điểm off-curve (`off_curve_points_accepted = 5`), và câu trả lời "giải mã được hay không" lộ ra `d mod r` **tới dấu** ở đúng hai dạng: ở ba bậc 3, 7 và 11 đúng một ứng viên giải mã được (các ứng viên còn lại dừng ở `Key Data Integrity failed`) nên câu trả lời là tập `{k, r−k}`; ở hai bậc 5 và 13 **không** ứng viên nào tới được bước kiểm tra khoá phiên — mọi ứng viên dừng trước đó với `Cannot read properties of null (reading 'fromRed')`, vì `d·V` là điểm vô cực khi `d ≡ 0 (mod r)` — nên câu trả lời là `[0]`. Cả năm đều khớp với residue của chính khoá dùng thử sinh **trong** lần chạy (`victim.generated_in_run = true`); `modulus_product = 15 015`. Trên 4.3.0, `keyFromPublic` từ chối mọi điểm off-curve bằng `Invalid elliptic public key`, `off_curve_points_accepted = 0`, không ứng viên nào được giải mã và không residue nào lộ ra. Log thô nằm ở `evidence/cve/CVE-2019-9155/openpgp-4.2.0.stdout.json` và `evidence/cve/CVE-2019-9155/openpgp-4.3.0.stdout.json`; `lab/tests/test_cve_openpgp_oracle.py` dựng lại từng điểm từ nhãn của nó rồi kiểm lại cả hai log.

**Điều chưa làm.** Khôi phục trọn khoá **không** được thử: năm residue — ba trong số đó chỉ biết tới dấu — ghép lại cũng chỉ cho `d mod 15 015`, trong khi khoá dài 256 bit. Vì vậy attempt mang `ok = true` **và** `partial = true`, và status guard chặn hồ sơ ở `partially_reproduced` — không bao giờ `reproduced`.

**Điểm lệch so với cách giữ bằng chứng của Track D.** Log thô công bố `oracle_answer` và `true_residue` của khoá dùng thử (sinh trong lần chạy; bản thân khoá không bao giờ được ghi ra), trong khi bằng chứng `p256_crt` của Track D lược bỏ `d_mod_modulus`. Ở đây residue chính là kết quả đo nên không bỏ được; sự khác nhau có chủ ý và được ghi lại ở `docs/requirements/requirements-map.md`.

Có một điểm cần ghi lại về sự không chắc chắn của nguồn, và nó đã được đối chiếu lại ngày 19/12/2026: bản ghi NVD (API 2.0) chỉ nêu `≤ 4.2.0` bị ảnh hưởng mà không nêu bản vá, còn OSV (`GHSA-77jf-fjjf-xcww`, cùng alias CVE-2019-9155) ghi khoảng `introduced 0 → fixed 4.3.0`. Hồ sơ vì vậy giữ `affected` theo NVD và `fixed = 4.3.0` theo OSV, và `provenance.note` nói rõ hai trường ấy đến từ hai nguồn khác nhau; khoảng trống giữa chúng không bị đóng âm thầm, vì npm phát hành cả 4.2.1 lẫn 4.2.2 trước 4.3.0 — hai bản ấy vẫn bị ảnh hưởng theo OSV nhưng nằm ngoài cận của NVD. Log đối chiếu ở `docs/report/verification/cve-reference-check-2026-12-19.txt`.

Hạng mục còn mở của hồ sơ này không còn là dựng bản dựng hay oracle — cả hai đã có; phần còn lại là ghép CRT tới khi tích các bậc đủ lớn để khôi phục trọn khoá, nằm trong danh sách hướng mở rộng ở mục 9.4.

### 6.6 Đối chiếu hai bảng và bài học

Đối chiếu bảng trạng thái với bảng so sánh trước/sau vá, có thể rút ra năm bài học.

**Bài học 1 — "Thiếu một bước kiểm tra" là mẫu số chung của nhiều CVE.** Bốn trong bảy hồ sơ (Bouncy Castle, go-jose, pyca, OpenPGP.js) thuộc về cùng một lớp: bỏ kiểm tra điểm đầu vào hoặc bỏ kiểm tra nhóm con. Chính vì vậy, một control duy nhất (`SEC-C01`) phủ được nhiều CVE khác nhau, và bài học cho nhà phát triển là rất cụ thể: kiểm tra điểm trước khi nhân vô hướng, và kiểm tra nhóm con khi `h > 1` hoặc khi dùng đường cong nhị phân.

**Bài học 2 — Ranh giới vá không phải lúc nào cũng trùng với phiên bản đóng gói.** Việc đính chính go-jose từ 1.0.5 sang 1.0.4 cho thấy tầm quan trọng của việc đọc advisory gốc thay vì sao chép từ đề xuất. Một kết luận "đã vá" dựa trên phiên bản sai sẽ dẫn tới việc kiểm thử nhầm bản.

**Bài học 3 — Một lớp phòng thủ khác có thể che khuất tác động, nhưng không xoá lỗi.** Trường hợp go-jose cho thấy thư viện chuẩn hiện đại panic thay vì rò rỉ âm thầm. Điều này làm giảm tác động thực tế, nhưng lớp lỗi vẫn tồn tại ở thư viện ứng dụng, và một môi trường với thư viện chuẩn cũ hơn có thể không có chốt chặn đó.

**Bài học 4 — "Đã thử và không thấy" khác với "không tồn tại".** Hồ sơ OpenSSL là ví dụ rõ nhất: có bản dựng thật, có phép đo thật, có record đã commit — và kết quả null. Báo cáo giữ nguyên trạng thái `blocked` thay vì hạ xuống `literature_only` (vì đã thử) hay nâng lên `partially_reproduced` (vì không quan sát được hành vi lỗi).

**Bài học 5 — Tầm quan trọng lịch sử và tầm quan trọng hiện tại của bảy hồ sơ không giống nhau, nhưng lớp lỗi thì không hề cũ.** Ngày công bố trên NVD (đọc từ phản hồi thô đã commit trong `docs/report/verification/nvd-2026-12-19/`) chia bảy hồ sơ thành hai nhóm. Bốn hồ sơ có bản vá từ nhiều năm trước: Bouncy Castle (công bố 09/11/2015, vá ở 1.51), go-jose (28/03/2017, vá ở 1.0.4), OpenPGP.js (22/08/2019, vá ở 4.3.0) và PuTTY (15/04/2024, vá ở 0.81). Ba hồ sơ còn lại có ranh giới vá gần hơn hẳn: OpenSSL (20/01/2025, bảy nhánh phiên bản), pyca/cryptography (10/02/2026, vá ở 46.0.5) và node-forge (27/03/2026, vá ở 1.4.0). Với nhóm đầu, bản vá đã có từ nhiều năm trước nên rủi ro trực tiếp chỉ còn ở những triển khai còn dùng phiên bản cũ; với nhóm sau, bản vá mới hơn nhiều nên một triển khai chưa nâng cấp vẫn đang ở trong vùng ảnh hưởng. Nhưng xét theo **lớp lỗi** thì khoảng cách ấy biến mất: cùng một lớp "bỏ kiểm tra điểm đầu vào hoặc bỏ kiểm tra nhóm con" xuất hiện ở Bouncy Castle (2015), go-jose (2017), OpenPGP.js (2019) và pyca/cryptography (2026) — tức một lớp lỗi đã biết từ năm 2015 vẫn sinh ra CVE mới vào năm 2026. Đó là lý do báo cáo gắn cùng một control `SEC-C01` với cả bốn hồ sơ ấy thay vì coi chúng là chuyện lịch sử; ngược lại, hồ sơ node-forge (2026) thuộc lớp chính sách xác minh chữ ký chứ không thuộc lớp ấy, nên nó là ví dụ của một lớp lỗi *mới* trong bộ hồ sơ này chứ không phải của lớp cũ.

### 6.7 Giới hạn của chương

Ba giới hạn cần được nêu rõ.

Thứ nhất, bằng chứng của chương này là **hỗn hợp** giữa bản dựng thật và mô phỏng mức lớp lỗi; mỗi hồ sơ ghi rõ loại bằng chứng của nó, và cột ghi chú trong bảng so sánh nêu rõ phần nào không phải binary gốc.

Thứ hai, một số verdict dựa trên cache đã commit thay vì chạy lại: đánh giá độc lập ghi rõ rằng verdict của Bouncy Castle không được chạy lại trong phiên đó, mà chỉ kiểm cache đã commit.

Thứ ba, ranh giới phiên bản của cả bảy hồ sơ **đã** được đối chiếu lại với bản ghi NVD (API 2.0) ngày 19/12/2026: sáu hồ sơ khớp hoàn toàn, kể cả bảy khoảng phiên bản của CVE-2024-13176, riêng CVE-2019-9155 lấy `fixed` từ OSV vì NVD không nêu bản vá (mục 6.5); bốn hồ sơ dùng `CWE-20` trong khi NVD ghi `CWE-200`+`CWE-310`, `CWE-326`, `CWE-327` và `CWE-345`+`CWE-354` — khác phân loại, không khác phiên bản. Việc đối chiếu do chính tác giả làm trong đợt rà soát thứ tám, **không** phải một bên thứ ba độc lập, và nó không dựng lại bản nào; log ở `docs/report/verification/cve-reference-check-2026-12-19.txt`.

Cuối cùng, toàn bộ chương này nằm trong phạm vi một phòng thí nghiệm môn học chạy cục bộ. Đồ án không nhắm vào hệ thống thật, không phát hành exploit cho sản phẩm thật, và mọi mô tả về hành vi lỗi đều nhằm mục đích giải thích cơ chế và kiểm chứng bản vá.

## 7. Corpus & tái lập

Corpus D1–D8 (nhãn historical/synthetic/ctf-style), backup/restore, clean-rebuild, compose profiles, CI.

| id | nhãn | artifacts |
|---|---|---|
| D1 | synthetic | 1 |
| D2 | synthetic | 1 |
| D3 | synthetic | 1 |
| D4 | synthetic | 1 |
| D5 | synthetic | 1 |
| D6 | synthetic | 3 |
| D7 | historical | 8 |
| D8 | ctf-style | 9 |

### 7.1 Registry: nhãn, băm và phạm vi của corpus

Bảng registry ở đầu chương đến từ `data/public-corpus/registry.json`, được tái sinh trong container bằng `python -m lab.corpus.registry`; dấu thời gian UTC của lần tái sinh cuối là `generated_at = 2026-12-21T10:43:33Z` (nó đổi mỗi lần corpus đổi, nên báo cáo không gõ tay một ngày cố định). Registry có tám mục, phủ `D1–D8`, và **25 artifact**. Mỗi mục ghi `id`, `label`, `source_type`, `description` và danh sách artifact; mỗi artifact ghi `artifact_id`, `relative_path`, `sha256`, `size`, `media_type`. Nhờ đó, một người đọc có thể kiểm tra bất kỳ tệp nào trong corpus bằng `sha256sum` mà không cần tin lời báo cáo.

Nhãn chỉ có ba giá trị và được kiểm bằng enum của schema: `synthetic` (D1–D6), `historical` (D7) và `ctf-style` (D8). Sự phân biệt này quan trọng hơn vẻ ngoài của nó. `historical` nghĩa là dữ liệu gắn với một lỗ hổng đã công bố và có provenance truy được tới advisory gốc; `synthetic` nghĩa là dữ liệu do chính repo sinh ra để minh hoạ một cơ chế; `ctf-style` nghĩa là bài toán có dạng thử thách, có ground truth bị giữ lại. Không có mục nào được gắn nhãn là dữ liệu thật của một sản phẩm thật.

Có hai điểm đã đổi so với bản nghiệm thu gốc, và báo cáo ghi lại lịch sử đó thay vì làm như thể gate chưa từng đổi. Thứ nhất, gate Q3 trong `docs/experiments/acceptance.md` được viết ngày 03/12/2026 khi registry mới phủ D1–D7; nay registry phủ D1–D8 và chính gate đã được cập nhật tại chỗ — tiêu chí 1 của nó ghi `test_registry_covers_d1_to_d8` trong `lab/tests/test_corpus_registry.py`. Thứ hai, nhãn của D5 đã được sửa từ `ctf-style` thành `synthetic` trong phiên 17/12/2026, và D8 được thêm nhãn `ctf-style`. Không có nhãn nào bị sửa âm thầm: mỗi lần đổi để lại một ghi chú có ngày ngay trong `acceptance.md` (17/12 và 18/12/2026, nằm dưới bảng phân nhãn), và registry được tái sinh trong container sau mỗi thay đổi.

### 7.2 Từng corpus một

**D1 — tham số đường cong (`curves.json`).** Mười hai đường cong: năm đường cong toy bậc nguyên tố (`toy16`, `toy20`, `toy24`, `toy28`, `toy32`), ba đường cong chuẩn (P-256, secp256k1, P-521) và bốn đường cong "unsafe" dùng để giảng dạy (bậc mịn, dị thường, kỳ dị, siêu đẳng). Mỗi bản ghi có `p`, `a`, `b`, `Gx`, `Gy`, `n`, `h` ở dạng chuỗi thập phân, cùng các cờ `discriminant_ok`, `generator_on_curve`, `n_prime`, `generic_security_bits`. Đây là nơi duy nhất trong corpus chứa tham số đường cong chuẩn, và nó chỉ chứa **tham số** — không có phép đo nào trên các đường cong chuẩn.

**D2 — benchmark ECDLP (`ecdlp-benchmarks.json`).** 120 dòng trial (6 ô × 20 trial) của baseline A cộng 6 dòng tổng hợp, kèm metadata đo. Bốn cột `cpu_cycles`, `cpu_seconds`, `memory_bytes`, `timer_ticks` được đo thật trong phiên 18/12/2026; `cpu_cycles` cần container đo có `CAP_PERFMON`, nếu không thì `null` kèm lý do `EPERM`. Chi tiết nằm ở mục 5.1.3.

**D3 — chữ ký thiên lệch (`biased-signatures.json`).** Bốn tập: `D3-p521-msb9-80` (80 chữ ký P-521, 9 bit cao của nonce bằng 0, nhãn `synthetic` ở mức lớp lỗi PuTTY chứ không phải bản dựng PuTTY), `D3-toy32-msb8-40`, và hai tập đối chứng: `D3-rfc6979-toy32-40` là đối chứng **âm** (nonce RFC 6979, không thiên lệch, nên giả định HNP `msb_zero` sai và không thu hồi được khoá), còn `D3-nonce-reuse-toy32-2` là đối chứng **dương đại số** (hai chữ ký dùng lại cùng một nonce, nên khoá thu hồi được bằng công thức đóng từ `r` lặp lại, không phải bằng HNP). Mỗi tập ghi `key_id`, khoá công khai, `nonce_class`, `leaked_bits_class` và số lượng.

**D4 — điểm invalid-curve (`points.json`).** Mười điểm trên đường cong toy `y² = x³ + 2x + 54` trên `F_65519` (bậc 65357): hai điểm hợp lệ, năm điểm thuộc nhóm con bậc nhỏ, điểm vô cực, một điểm ngoài miền toạ độ và một điểm nằm ngoài đường cong. Mỗi điểm có ba nhãn kết quả tách biệt (`validator_result`, `protocol_result`, `vulnerable_behavior`) — chi tiết ở mục 4.1.2.

**D5 — ma trận xác minh (`verification.json`).** Mười hai fixture trên ba sơ đồ (secp256k1, Ed25519, JWT ES256), 28 dòng ma trận, sáu adapter, năm thư viện; mọi dòng đều `match = true`. Chi tiết ở mục 4.4.

**D6 — vết thời gian (ba artifact).** `timing-traces.jsonl` (100 000 vết, 22 675 456 byte ≈ 21,6 MiB), `timing-metadata.json`, và `openssl-cve-2024-13176-timing.json` — bản ghi phép đo mức phát hiện trên hai bản dựng OpenSSL thật. Ba tệp này có ba vai trò khác nhau và không nên gộp làm một: tệp vết là dữ liệu tổng hợp, metadata mô tả cách đo, còn bản ghi OpenSSL là phép đo trên phần mềm thật với kết quả null.

**D7 — hồ sơ CVE (tám tệp).** Bảy dossier `CVE-*.json` cộng `summary.json`. Phân bố trạng thái là 3 `reproduced`, 3 `partially_reproduced`, 0 `literature_only`, 1 `blocked`; `summary.json` ghi `generated_from = captured`, nghĩa là từng attempt được chạy trong container toolchain riêng của CVE đó rồi gộp lại bằng `--attempts-from`, chứ không phải từ một con số gõ tay. Giá trị ấy không phải hằng số: `lab/cve/run_h.py` ghi `captured` chỉ khi lần chạy thật sự gộp `--attempts-from`, `live` khi tự chạy các reproduction, và `committed` khi dựng lại từ chính các dossier đã commit; ở chế độ `committed` một dossier thiếu sẽ dừng lần chạy thay vì sinh bảy hồ sơ `literature_only`, và `test_generated_from_names_the_source_the_run_really_used` ghim cả ba giá trị. Năm trong sáu dossier `real_build` trỏ `evidence.relative_path` tới **stdout thô** của chính bản dựng đó trong `evidence/cve/<cve>/` — không trỏ vào chính dossier, vì một con trỏ tự tham chiếu không chứng minh được điều gì; ngoại lệ là `CVE-2024-13176` (`status = blocked`), trỏ tới `data/public-corpus/D6/openssl-cve-2024-13176-timing.json` — bản ghi phép đo mức phát hiện của chính bản dựng OpenSSL ấy, nằm trong corpus D6 chứ không phải stdout thô trong `evidence/cve/`. Hồ sơ `class_synthetic` duy nhất còn lại là `CVE-2024-31497` (PuTTY): nó chạy ngay trong tiến trình lab và **không** có `relative_path` vì không có stdout của công cụ ngoài để giữ, nên trường đó được bỏ hẳn thay vì điền một đường dẫn không tồn tại. `CVE-2026-26007` (pyca/cryptography) từng là hồ sơ duy nhất vừa có lớp synthetic vừa có `relative_path`; từ đợt 15 nó là `real_build` hẳn, `relative_path` trỏ tới stdout của phép đo witness trên bản 45.0.0, còn stdout của bản vá 46.0.5 nằm cạnh nó và được liệt kê trong `attempt.raw_logs`. `summary.json` còn ghi `spec_field_mapping`, tức tên trường tối thiểu của đề bài (§12, hàng D7) ứng với từng khoá của dossier.

**D8 — thử thách lattice và bộ sinh yếu (chín tệp).** Bốn tệp ctf-style do `lab/track_e/ctf_corpus.py` sinh (`msb_known` 48 chữ ký, `lsb_known` 48, `window` 14, `linear` 2) và năm tệp do `lab/corpus/d8_low_entropy.py` sinh trong phiên 18/12/2026: ba tệp dương (`prng_lcg_public` 12 chữ ký, `prng_mt19937` 8, `truncated_nonce` 8) và hai đối chứng âm (`prng_mt19937_full_width`, `csprng_rfc6979`, đều 12 chữ ký, `nonce_bits = 256`). Mỗi tệp chỉ chứa `public_key`, `signatures`, `nonce_bits`, mô tả công khai của bộ sinh, `expected_solver_outcome` và `ground_truth`; khoá `d`, các nonce và seed sinh dữ liệu **không** được ghi vào tệp. Chi tiết ở mục 4.2.4.

### 7.3 Cách ly ground truth

Corpus công khai chỉ là một nửa của bài toán tái lập; nửa còn lại là việc giữ ground truth ngoài tầm tay của solver. Cơ chế đang dùng được mô tả trong `docs/experiments/truth-isolation.md`:

- Ground truth nằm ở `runtime/truth/<run_id>/`, là thư mục anh em của `runs/`; chỉ adapter ghi, chỉ evaluator đọc. Thư mục được `chmod 0700`, tệp `0600`.
- Solver chạy như một tiến trình con với `cwd = runs/<run_id>/` và môi trường chỉ gồm `PATH`, `PYTHONPATH`, `PYTHONHASHSEED`; mọi biến khác — kể cả biến chứa đường dẫn tới truth — bị loại bỏ.
- Runner băm các tệp truth ngay sau `prepare()` và các input công khai ngay trước khi chạy solver, giữ digest trong bộ nhớ. Nếu solver sửa hay xoá input công khai, hoặc sửa/thêm tệp truth, run bị đánh `failed` với `outcome = inconclusive` và `detail.reason = "inputs modified by solver"`.
- Evaluator lấy khoá công khai `Q` và đường cong từ thư mục truth, **không** từ thư mục công khai, và luôn xác minh candidate bằng toán (`d·G = Q`), không tin báo cáo của solver.
- Số liệu do solver tự khai chỉ được giữ trong một danh sách cho phép (`group_ops`, `lattice_dim`, `candidates` — `lab/common/run_support.py::SOLVER_METRIC_KEYS`), đặt dưới `metrics.solver`, và không được ghi đè số đo của runner hay adapter.

Hai test canh hai bất biến quan trọng nhất: `test_truth_not_in_public` và `test_solver_env_scrubbed` trong `lab/tests/test_runner.py`.

Giới hạn của cơ chế này phải nói thẳng. Đây **không** phải sandbox hệ điều hành: một solver cố ý gian lận vẫn đọc được tệp truth nếu biết đường dẫn tuyệt đối, vì nó chạy cùng user. Cách ly bằng container hoặc user riêng vẫn là hạng mục mở. Nghiêm trọng hơn ở phạm vi track: cơ chế tiến trình con + scrub môi trường + digest áp dụng cho các track chạy qua runner (A và D), còn các thí nghiệm Track E, F, G gọi solver và translator **trong cùng tiến trình** lab, nên không có ranh giới tiến trình giữa solver và ground truth. Bù lại, ground truth không được ghi vào artifact công khai và evaluator luôn kiểm tra bằng toán. Đây là giới hạn đã biết (mục L4 của `docs/report/independent-review.md`), không phải một cơ chế bảo mật.

### 7.4 Tái sinh corpus và ý nghĩa của chữ "tái lập"

Mỗi corpus có một lệnh tái sinh riêng, đều chạy trong container `ecclab/lab` (Linux aarch64, `Linux-7.0.0-1013-oracle-aarch64-with-glibc2.36`, Python 3.12.16, `gcc (Debian 12.2.0-14+deb12u1) 12.2.0`):

| Corpus | Lệnh | Ghi chú |
|---|---|---|
| D1 | `python -m lab.tools.gen_toy_curves --bits 16,20,24,28,32 --seed 2026 && python -m lab.corpus.d1_enrich` | **hai bước**: bước 1 sinh các đường cong toy cùng ba đường cong chuẩn, bước 2 thêm bốn đường cong dạy học và mọi trường dẫn xuất (`#E`, `subgroup_n`, `cofactor_h`, `largest_prime_factor`, `category`, `anomalous`, `embedding_degree`); tái lập **bit-for-bit** |
| D2 | `python -m lab.corpus.d2_benchmark` | ~42 s cho 120 tiến trình con (đo 18/12/2026, container `--user 0:0 --cap-add PERFMON`) |
| D6 | `python -m lab.corpus.d6_timing` | ~5 s |
| D8 (phần mới) | `python -m lab.corpus.d8_low_entropy` | sinh 5 tệp low-entropy/PRNG |
| Registry | `python -m lab.corpus.registry` | bắt buộc sau mỗi thay đổi corpus |

`lab/tests/test_corpus_registry.py` dựng lại registry rồi so với bản đã commit, nên bước tái sinh registry là bắt buộc chứ không phải thói quen. Phiên 18/12/2026 đã chạy đúng bốn lệnh D2/D6/D8/registry; ngày 19/12/2026 lệnh hai bước của D1 được chạy lại trong container và cho tệp **trùng byte** với bản đã commit (`test_d1_is_rebuilt_byte_for_byte_by_the_documented_two_step_pipeline` khoá lại đúng tính chất đó). Bản ghi chi tiết nằm trong `docs/experiments/corpus.md`.

Chữ "tái lập" ở đây cần được đọc đúng. Với các corpus **dữ liệu** (D1, D3, D4, D5, D7, D8), tái lập nghĩa là sinh lại được cùng cấu trúc, cùng nhãn, cùng ràng buộc, và — với các tệp đã commit — cùng băm SHA-256. Với các corpus **phép đo** (D2, D6), tái lập nghĩa là chạy lại được cùng quy trình đo trên cùng loại host, chứ **không** phải bit-for-bit. Bản ghi phiên 18/12 nêu rõ: `cpu_seconds`, `timer_ticks`, `memory_bytes` của D2 thay đổi giữa các lần chạy; và ở D6, median của ba lớp dài đã đổi từ 33 360 ns sang 26 680–26 681 ns trong khi checksum workload trùng hệt. Nguyên nhân của chênh lệch thời gian đó không được gán, và báo cáo này cũng không gán.

Một hệ quả thực hành: bảng số trong báo cáo được sinh từ artifact đã commit, nên nếu corpus được tái sinh, báo cáo phải được sinh lại. Đó chính là lý do `python -m lab.reporting.thesis` là bước cuối của mọi phiên làm việc, và là lý do chương này liệt kê lệnh thay vì chỉ liệt kê kết quả.

### 7.5 Sao lưu, khôi phục và clean-rebuild

Bằng chứng và corpus cần một quy trình sao lưu có kiểm chứng, vì "có file backup" không đồng nghĩa với "khôi phục được".

`scripts/ops/backup.sh` đóng gói `runs/` và `data/public-corpus/` thành một tarball `.tar.gz` bằng `uv run python -m lab.ops.backup`, đặt trong `runtime/backup/` với tên theo dấu thời gian UTC; nếu Postgres của lab đang chạy ở `127.0.0.1:55432` thì script kèm thêm một bản `pg_dump`, và nếu `pg_dump` thất bại thì script xoá bản SQL, giữ tarball và báo lỗi thay vì để lại một bản dump dở dang.

`scripts/ops/restore.sh` gọi `lab.ops.backup.restore` vào một thư mục đích. Phần lõi `lab/ops/backup.py` làm ba việc: `digest_tree` tính SHA-256 cho mọi tệp dưới một gốc theo đường dẫn tương đối đã sắp xếp (bỏ qua symlink); `backup` thêm các đường dẫn vào tarball với tên tương đối so với gốc repo; `restore` duyệt từng thành viên và **bỏ qua** mọi thành viên có tên tuyệt đối hoặc chứa thành phần `..`, dùng thêm bộ lọc `data` của thư viện chuẩn để chặn liên kết thoát gốc, và tiếp tục sau khi bỏ qua một thành viên bị từ chối thay vì huỷ cả lần khôi phục. Nhờ vậy một kho lưu trữ bị can thiệp không thể ghi ra ngoài thư mục đích, và cũng không làm hỏng phần còn lại của bản khôi phục. Gate Q6 trong `docs/experiments/acceptance.md` ghi kết quả kiểm: SHA-256 của toàn cây sau khi khôi phục khớp trước khi sao lưu, kể cả tệp rỗng.

`scripts/ops/clean-rebuild.sh` là bài tập tái dựng từ cây sạch: xoá `node_modules`, `runtime`, `.venv` (chỉ những thứ bị `.gitignore`), cài lại bằng `pnpm install --frozen-lockfile` và `uv sync`, rồi chạy `make test`. Script tuyên bố rõ nó phá huỷ **chỉ** các artifact sinh ra hoặc bị bỏ qua, không đụng tới tệp đã theo dõi, và nó được viết cho mục đích kiểm tra bàn giao chứ không phải để chạy hàng ngày.

### 7.6 Hồ sơ triển khai và CI

Hệ thống có sáu hồ sơ triển khai (`standard`, `fixed`, `D_missing_validation`, `E_nonce_bias`, `F_vulnerable_build`, `G_weak_policy`), mỗi hồ sơ là một tệp tham số trong `deploy/profiles/` nạp qua `SWAP_PROFILE`; không còn tệp `deploy/compose/profiles.yml`. Lỗi chỉ được bật qua hồ sơ do người vận hành chọn lúc dựng môi trường, và ứng dụng web không có nút bật hay tắt lỗi — có test canh đúng điều đó (`test_ops_config.py::test_dapp_has_no_fault_toggle`).

CI (`docs/ops/ci.md`, `.github/workflows/ci.yml`) có bốn job và mỗi job có `timeout-minutes`:

| Job | Kiểm cái gì |
|---|---|
| `containers` | Bản sao của `make test` nhưng bind-mount từng thư mục cần thiết thay vì cả repo |
| `lab` | Toolchain trên host: `make db-up`, `make test-host`, `make test-backend`, `make test-chain`, rồi `pytest -m slow lab/tests tests/integration` |
| `compose-smoke` | Dựng stack compose thật: `make lab-up PROFILE=standard` → healthcheck qua edge HTTPS → `make seed-demo` → `make smoke` → `make lab-switch PROFILE=fixed` → dọn dẹp |
| `ops` | Kiểm tra tĩnh: parse compose cho sáu hồ sơ, chỉ `edge` publish cổng, mạng nội bộ, hardening từng service |

Job `containers` cố ý **không** mount `runtime/`, `runs/`, `node_modules`, `.venv`, `deploy/certs`, `.env*`; hai thư mục đầu trong container là thư mục rỗng lấy từ `$RUNNER_TEMP`, nên container test vừa không thấy bí mật, vừa không ghi bằng chứng vào checkout. Job `lab` có một bước chặn skip: nếu log chứa `live lab chain unavailable` hoặc `deployments manifest missing` thì job fail — trước đó `tests/integration` luôn bị bỏ qua trong CI mà không ai biết.

Ranh giới trung thực của CI cũng được ghi lại, và báo cáo này nhắc lại vì nó quyết định số nào trong báo cáo **không** đến từ CI: Track F không đo được timing OpenSSL thật (cần image `ecclab/openssl` và core đã ghim; runner GitHub là VM chia sẻ và không phải x86_64 lab); `make cycle`, `make run-track`, `make report`, `make dashboard` chưa có trong CI; `make test-backend-smoke` và `make test-dapp-e2e` chưa có; bốn hồ sơ lỗi chỉ được parse chứ không được dựng stack thật; CI không ghim image theo digest.

### 7.7 Bằng chứng trong repo: `evidence/`

Trước phiên 18/12/2026, bằng chứng chạy thật chỉ tồn tại trên host đo: `runs/` bị `.gitignore` vì hai lý do — manifest và `cycle.json` ghi đường dẫn **tuyệt đối** của host, và run oracle đơn lẻ của Track D (`runs/D-*/`) chứa `candidate.json` với khoá riêng mà solver thu được. Nay repo có thêm `evidence/`: bản đã biên tập của `runs/`, chỉ gồm manifest và artifact công khai, đường dẫn tương đối, **không** có ground truth. `runs/` nguyên bản vẫn bị bỏ qua; chỉ `runs/.gitkeep` được theo dõi để một bản clone sạch có thư mục ghi được cho bind mount của compose.

Trạng thái git được ghi chính xác: `evidence/` đi kèm repo ở commit **sau** commit đã sinh ra nó, và `evidence/index.json` ghi `git_commit` của commit sinh bộ bằng chứng (không phải của commit chứa nó) — nhờ vậy người đọc biết bằng chứng khớp với mã nào. Bảng chi tiết từng tệp nằm ở mục 10.1 và được generator sinh trực tiếp từ `index.json`.

`evidence/extract_evidence.py` (thư viện chuẩn, cộng `lab.reporting.portfolio` cho phép chiếu run và `jsonschema` nếu có để kiểm manifest theo schema) áp dụng tám quy tắc và dừng ngay bằng `SystemExit` khi một quy tắc bị vi phạm — không bao giờ "sửa cho qua":

1. Chọn vòng lặp (cycle) mới nhất theo tên của mỗi track D/E/F/G cộng đúng hai run phía của nó.
2. Chỉ sao chép tệp JSON mà manifest của run đó liệt kê, trong danh sách cho phép `ALLOWED_ARTIFACTS` (`cycle.json`, `sweep.json`, `sweep_n.json`, `analysis.json`, `collection.json`, `comparison.json`, `before_after.json`), cộng chính `manifest.json`; không sao chép thư mục con, không sao chép `runs/D-*/`, không sao chép `truth/`.
3. Viết lại đường dẫn: `artifacts[].relative_path` thành tương đối so với thư mục run; `before.manifest` / `after.manifest` trong `cycle.json` thành tương đối so với thư mục cycle và trỏ tới bản sao trong `evidence/`; **mọi** đường dẫn tuyệt đối còn lại trỏ vào repo trong payload (ví dụ `run_dir` mà `comparison.json` của Track D ghi cho run oracle) thành tương đối so với gốc repo, kèm **đường dẫn trường** đã sửa trong `rewritten`. Tệp không có gì để sửa được sao chép **nguyên byte**. Trường `git_commit` của manifest **không** bị sửa: bản sao giữ nguyên commit mà run nguồn ghi lúc chạy.
4. Quét bản sao: không chuỗi nào là đường dẫn tuyệt đối, không khoá bí mật nào lọt qua.
5. Ghi `evidence/index.json` với nguồn, SHA-256 gốc, SHA-256 bản sao, thời điểm trích xuất, commit **trích xuất** (`git_commit`) và commit mà **runner** ghi lúc chạy (`source_runs_git_commit` kèm cơ sở `source_runs_git_commit_basis`).
6. Với artifact **độc lập** — tệp không thuộc run nào nên không có `artifacts[]` để dựa vào (`sweep_n.json`, `sweep_q.json`, lưới E05 `sweep.json` lọc theo hình dạng vì cùng tên với `sweep.json` của vòng lặp, `lattice_profile.json`, và bộ bằng chứng Track F `TRACK_F_EVIDENCE_FILES`) — chỉ sao chép khi tên tệp nằm trong danh sách cho phép riêng; đường dẫn tuyệt đối trỏ vào repo được viết lại thành tương đối và **ghi đường dẫn trường** đã sửa vào `rewritten` (không ghi giá trị cũ, để chính index không chứa đường dẫn máy đo); tệp không có gì để sửa được sao chép **nguyên byte**. Ngoại lệ duy nhất của “sao chép” là `p256_crt.json` của nhánh P-256: file nguồn giữ `d mod M` mà kẻ tấn công thu được nên **không** được sao chép — script chỉ ghi bản tóm tắt đã biên tập `p256_crt_summary.json` lấy theo danh sách trường cho phép, không giữ residue nào.
7. Ghi `evidence/run-index.json`: phép chiếu **đã commit** của `runs/**/manifest.json` (chỉ trường được phép, giữ cả run failed/timed_out). Đây là thứ `lab.reporting.thesis` và `lab.reporting.portfolio` đọc — `runs/` bị `.gitignore` nên một báo cáo đọc trực tiếp `runs/` sẽ không tái lập được từ một bản clone sạch.
8. `evidence/cve/<cve>/*.stdout.json` **không** do script này sinh hay dọn: chúng là stdout thô của chính bản dựng thật (`lab.cve.reproductions.*.attempt(raw_log_dir=…)`), script chỉ **lập chỉ mục** chúng. Thứ tự bắt buộc là chạy reproduction trước, rồi mới chạy script này.

Tám quy tắc đó cũng được viết thành `evidence/README.md`, để người đọc không phải suy ra từ mã. Index có **49 mục** (14 `artifact`, 12 `run-manifest`, 10 `cve-raw-log`, 8 `track-f-evidence`, 3 `sweep`, 1 `lattice-profile`, 1 `p256-crt-summary`), tổng dung lượng **96 019 byte**; `extracted_at = 2026-12-19T07:09:30Z`, `git_commit = 45eb7f42…` (nguồn `env GIT_COMMIT`), `source_runs_git_commit = 2b6c806f…`, `schema_validated = true`. Chuỗi `selection` của index ghi: “cycle mới nhất theo tên của mỗi track D/E/F/G + hai run phía của nó + sweep N P-521 mới nhất + sweep Q Track D mới nhất + lưới E05 Track E mới nhất + hồ sơ lattice Track E mới nhất + bằng chứng Track F của run không có manifest mới nhất + stdout thô của các CVE reproduction + bản tóm tắt đã biên tập của lần chạy CRT P-256 mới nhất”. Index được cập nhật **tăng dần** vào `2026-12-21T10:43:40Z` cho phạm vi `cve-raw-log` (4 mục được lập chỉ mục lại tại chỗ), KHÔNG trích xuất lại toàn bộ; index tự ghi lý do: “Đợt 15 dựng witness off-subgroup thật cho CVE-2026-26007 và đo lại sau khi sửa probe (bậc của witness được đo bằng `k·P == O`; `accepted` nhìn cả ba đường nạp): stdout thô của pyca/cryptography 45.0.0 và 46.0.5 được ghi lại. Bốn tệp ở trên — hai stdout OpenPGP.js của đợt 14 (nội dung không đổi) và hai stdout pyca/cryptography của đợt 15 — được lập chỉ mục lại tại chỗ bằng `index_cve_raw_logs()`, đúng hàm mà một lần trích xuất toàn bộ dùng cho loại mục này, nên hash và kích thước khớp với tệp đang nằm trên đĩa. Mọi mục khác vẫn đến từ lần trích xuất ghi ở trên.”. Mỗi mục ghi `path`, `kind`, `source`, `source_sha256`, `source_size`, `sha256`, `size` và danh sách trường đã được viết lại; các mục manifest ghi thêm `run_id`, `track`, `profile`, `outcome`, `created_at`.

Hai điều cần nói thẳng về phạm vi. Thứ nhất, `p256_crt.json` của nhánh P-256 (mục 4.1.4) **không** nằm trong `evidence/`: nó chứa `d mod M` mà kẻ tấn công thu được, nên `evidence/` chỉ giữ bản tóm tắt đã biên tập `p256_crt_summary.json` (số đếm, `d = null`, không residue) — bảng ở mục 4.1.4 được sinh từ chính bản tóm tắt đó, còn số liệu chi tiết hơn nằm ở `docs/experiments/track-d.md` §D06. Thứ hai, bộ bằng chứng ghi **hai** commit khác nhau và không được lẫn: `git_commit` của index là commit của **lần trích xuất**, còn `source_runs_git_commit` — cùng `git_commit` trong từng bản sao `manifest.json` — là commit mà **runner** thấy lúc chạy. Script **không** đóng dấu commit trích xuất đè lên manifest của run, nên manifest trong `evidence/` vẫn nói đúng run được sinh ở commit nào; `lab/tests/test_manifest.py` đối chiếu bản sao với manifest nguồn trong `runs/` khi thư mục này có mặt. Hai giá trị này **không nhất thiết trùng nhau** và cả hai đều được in ngay phía trên, sinh từ `evidence/index.json`; trong bộ hiện tại chúng **khác nhau** (cả hai giá trị đã được in ở câu trên, sinh từ `evidence/index.json`): `source_runs_git_commit` là commit mà bốn vòng lặp đã được chạy lại ngày 19/12, còn `git_commit` là commit của lần trích xuất lại sau đợt rà soát độc lập thứ ba, thực hiện **mà không chạy lại run nào** (lý do từng thay đổi nằm ở `evidence/README.md` §8).

Điều quan trọng hơn là phải nói rõ **vì sao bộ bằng chứng phải được chạy lại**. Bộ bằng chứng của phiên 18/12 (bốn vòng lặp sinh lúc 10:16) đã cũ hơn cây mã: sau 10:16, `lab/track_d/experiments/run_d.py` được thêm `Q_GRID`, tham số `trials_root` của `sweep_q` và CLI `--sweep-q`; bốn module `lab/cve/reproductions/` chạy phần mềm thật (`bouncy_castle`, `go_jose`, `node_forge`, `pyca_cryptography`) được thêm tham số `raw_log_dir` để giữ stdout thô; `lab/cve/run_h.py` được thêm `--attempts-from`. Chính artifact của 10:16 còn mang dấu của mã cũ — `manifest.json` của vòng lặp Track E ghi `seed_policy = solver_only` trong khi cả hai manifest phía của nó ghi `key_and_solver` (`lab/cycle.py` nay đọc `seed` / `seed_policy` / `budget_seconds` từ manifest của hai phía và đo `attack_unchanged` thay vì ghi hằng số `true`); cả mười hai manifest ghi `created_at` dạng ISO có micro-giây trong khi `write_aggregate_manifest` trong `lab/run_track.py` nay ghi dạng giây `…Z`; `manifest.json` của run đơn lẻ không có `git_commit`, trường mà `write_manifest` trong `lab/common/manifest.py` nay ghi; và `comparison.json` của Track D không có trường `rejected` mà `run_d.py` nay thêm. Vì vậy ngày 19/12/2026 bốn vòng lặp D/E/F/G và mọi artifact độc lập của lab (lưới E05, sweep Q, sweep N, hồ sơ lattice, bộ bằng chứng Track F) đã được **chạy lại** trên cây mã `2b6c806`, rồi `evidence/extract_evidence.py` trích xuất lại: nhờ vậy bộ bằng chứng hiện tại đồng nhất với mã sinh run (cả bốn vòng lặp ghi `created_at` dạng giây và `git_commit` của run; `seed_policy` mà mỗi vòng lặp ghi chính là `seed_policy` mà hai phía của nó ghi — Track E `key_and_solver`, còn D/F/G `solver_only` — nên bất thường của vòng lặp E ngày 18/12 đã hết). Riêng bảy tệp stdout thô trong `evidence/cve/` (22:25 ngày 18/12) **không** được chạy lại — chúng được sinh bằng chính mã `raw_log_dir` đã nằm trong `2b6c806`, và vì không có run manifest nên không mang `git_commit` riêng: index chỉ ghim `sha256` và đường dẫn nguồn của chúng. Việc `source_runs_git_commit` trước đây ghi `"unknown"` là do `lab/common/environment.py` bỏ qua `$GIT_COMMIT` mà `make` đã truyền vào container, nên mọi run sinh trong container ghi `git_commit: "unknown"` vào `environment.json` trong khi manifest của chính run đó ghi commit thật; nay hàm đọc biến môi trường trước, rồi mới hỏi `git`, rồi mới `"unknown"` — có test khoá lại.

### 7.8 Giới hạn của corpus

Corpus này được dựng để trả lời các câu hỏi về **cơ chế**, và giới hạn của nó là giới hạn của chính các câu hỏi đó:

- **Không có dữ liệu thật của sản phẩm thật.** D1–D6 và D8 là dữ liệu do repo sinh; chỉ D7 gắn với lỗ hổng đã công bố, và ngay cả ở D7, một trong bảy hồ sơ (`CVE-2024-31497` PuTTY, `attempt.tier = class_synthetic`) chỉ tái lập ở mức lớp lỗi chứ không phải binary gốc, và sáu hồ sơ còn lại là bản dựng thật — trong đó `CVE-2016-9121` (go-jose) chỉ tái lập một phần vì stdlib Go chặn điểm sai đường cong, còn `CVE-2019-9155` (OpenPGP.js) đo được oracle residue trên bản dựng thật nhưng không thử khôi phục trọn khoá.
- **D6 không phải phép đo CVE.** Workload là bản đứng thay tổng hợp cho phép nhân vô hướng (`work_scale = 20000`), `host_suitable_for_cve_timing = false`; bản ghi OpenSSL thật là một phép đo mức phát hiện với kết quả null.
- **D2 không có đường cong chuẩn.** ECDLP tổng quát trên P-256 hay secp256k1 cần khoảng `2^128` phép nhóm; một dòng "cỡ nhỏ" cho đường cong chuẩn chỉ có thể là phép tính không thể chạy hoặc một đường cong toy đội tên đường cong chuẩn.
- **Hai đối chứng âm ở D8 không phủ mọi bộ sinh yếu.** Chúng cho thấy "PRNG yếu nhưng đầu ra đủ 256 bit" và "nonce RFC 6979" không thu hồi được khoá; chúng không phủ việc khôi phục **trạng thái** của MT19937, vốn là một đường tấn công khác và không được tuyên bố ở đây.
- **Tái lập không đồng nghĩa với tái tạo bit-for-bit** đối với các corpus phép đo, như đã nêu ở mục 7.4.

## 8. Đánh giá & thống kê

Thống kê: success rate theo N/Q, CI 95%, p-value, đo trước/sau vá cùng ngân sách (xem các gate Q1–Q6). Tổng số run: 90.

### 8.0 Biểu đồ từ artifact


![Kiến trúc hệ thống — phân vùng (zones)](figures/architecture-zones.png)

*Kiến trúc hệ thống — phân vùng (zones)*

![Baseline A — median group operations vs √n](figures/baseline-scaling.png)

*Baseline A — median group operations vs √n*

![Số artifact của corpus D1–D8](figures/corpus-coverage.png)

*Số artifact của corpus D1–D8*

![Trạng thái tái hiện 7 CVE (D7)](figures/cve-status.png)

*Trạng thái tái hiện 7 CVE (D7)*

![Mô hình tổng quát đồ án — chín bước × bốn track tấn công, W_eff và vòng lặp bằng chứng](figures/model-overview.png)

*Mô hình tổng quát đồ án — chín bước × bốn track tấn công, W_eff và vòng lặp bằng chứng*

![Topology triển khai (compose profiles)](figures/system-topology.png)

*Topology triển khai (compose profiles)*

![Track D — chi phí truy vấn trước/sau vá](figures/track-d-queries.png)

*Track D — chi phí truy vấn trước/sau vá*

![Track D — success rate theo ngân sách truy vấn Q (95% CI)](figures/track-d-success-vs-q.png)

*Track D — success rate theo ngân sách truy vấn Q (95% CI)*

![Track E — success rate theo N (95% CI)](figures/track-e-success-vs-n.png)

*Track E — success rate theo N (95% CI)*

![Luồng lệnh swap: edge → API → chain](figures/transaction-flow.png)

*Luồng lệnh swap: edge → API → chain*

### 8.1 Cách đọc các con số trong báo cáo

Chương này không thêm thí nghiệm mới; nó đặt mọi con số của các chương trước vào một khung đọc thống nhất, và nói rõ chỗ nào khung đó **không** đủ để kết luận.

Báo cáo dùng ba loại số, và người đọc cần biết mình đang đọc loại nào:

- **Số đo** — đọc được từ artifact: median thời gian, số truy vấn oracle, số phép toán nhóm, tỉ lệ thành công, độ chính xác trên holdout. Đây là loại số duy nhất được dùng để kết luận.
- **Số mô hình** — ước lượng từ tham số đại diện, ví dụ bảng `W_eff` ở chương 2. Bảng đó ghi rõ nó là *model estimate*, không phải số đo.
- **Số trích dẫn từ đề bài** — các mốc công bố (PuTTY, Minerva, TPM-FAIL). Chúng đã được đối chiếu với bản gốc ngày 20/12/2026 (mục 10.8) nhưng vẫn **không** được dùng làm mục tiêu phải đạt.

Bốn quy tắc thống kê được áp dụng xuyên suốt:

1. **Lưới tham số chốt trước khi chạy.** Sweep của Track E dùng `run_e.GRID` cố định; việc tinh chỉnh và tập holdout được tách riêng.
2. **Giữ mọi trial, kể cả thất bại.** Tỉ lệ thành công luôn đi kèm số trial và khoảng tin cậy Wilson 95%; các cấu hình quá ít dữ liệu (ví dụ 8-bit/4 chữ ký) được giữ lại với tỉ lệ 0,0 chứ không bị xoá.
3. **Quyết định bằng cỡ hiệu ứng và khoảng tin cậy trước, p-value sau.** Mọi bảng phân tích đều ghi `ci_also_reported_not_only_p = true`.
4. **Kết quả null luôn đi kèm giới hạn nhạy.** `p > 0,05` không được dịch thành "không có rò rỉ"; nó chỉ nói rằng ở cỡ mẫu và độ phân giải này, không phân biệt được.

### 8.2 Tổng hợp run và bản bằng chứng trong `evidence/`

Bảng tổng hợp run ở đầu chương 4 (track, tổng run, phân bố theo status) được sinh từ `evidence/run-index.json` — phép chiếu **đã commit** của mọi `runs/**/manifest.json` trên host đo, kể cả `failed` và `timed_out` — nên bảng tái lập được từ một bản clone sạch, nơi `runs/` không tồn tại (dashboard đọc `runs/` sống và chỉ quay về index này khi thiếu `runs/`). Bản bằng chứng trong `evidence/` chỉ giữ phần chọn lọc: 12 manifest gồm bốn vòng lặp `cycle` và hai run phía của mỗi track, cộng các artifact độc lập (sweep N, sweep Q, lưới E05, hồ sơ lattice, bộ bằng chứng Track F, stdout thô của các CVE reproduction). Vì vậy hai con số khác nhau là đúng và không mâu thuẫn: index là toàn bộ lịch sử run, `evidence/` là bản biên tập của bốn vòng lặp mới nhất.

Bốn vòng lặp trong `evidence/cycles/*/cycle.json` cho cùng một verdict `fixed_verified`, và mỗi vòng ghi `attack_unchanged = true` cùng `parameter_changed` là đường dẫn tệp hồ sơ trước/sau:

| Track | Trước (hồ sơ lỗi) | Sau (hồ sơ `fixed`) | Verdict |
|---|---|---|---|
| D | `D_missing_validation` → `recovered`, 111 truy vấn, 5/5 residue | `fixed` → `blocked`, 111 truy vấn, 0/5 residue, `rejected = {3, 7, 11, 37, 53}` | `fixed_verified` |
| E | `E_nonce_bias` → `recovered`, 10/10 seed | `fixed` → `blocked`, 0/10 seed | `fixed_verified` |
| F | `F_vulnerable_build` → `detected` | `fixed` → `not_detected` | `fixed_verified` |
| G | `G_weak_policy` → `accepted_invalid` | `fixed` → `enforced` | `fixed_verified` |

Điểm quan trọng của bảng này không phải là bốn chữ `fixed_verified`, mà là ở chỗ **tấn công giữ nguyên** ở cả hai lần: cùng solver, cùng corpus, cùng seed, cùng ngân sách; khác biệt duy nhất là tệp tham số. Đó mới là điều biến một vòng lặp thành bằng chứng nhân quả thay vì hai lần chạy độc lập.

### 8.3 Thống kê theo từng track

**Track D.** Vòng lặp trong `evidence/` cho 111 truy vấn oracle ở cả hai phía. Bản lỗi khôi phục 5/5 residue nhóm con (bậc 3, 7, 11, 37, 53; tích 452 991 > 65 357 nên ghép CRT trên modulus vượt bậc nhóm), bản vá khôi phục 0/5 và ghi đủ năm bậc đó vào tập `rejected` (tập `ambiguous` rỗng) — tức bản vá không "che" kết quả, nó vẫn trả lời nhưng trả lời từ chối. Cách phân loại là một chính sách duy nhất cho mọi solver của Track D (`lab/track_d/solver/orders.py`): đúng một guess được chấp nhận thì bậc đó được **ghim** (`pinned`), hai guess trở lên thì **mơ hồ** (`ambiguous`, không bao giờ đoán), không guess nào thì bị **từ chối** (`rejected`). Số truy vấn không đổi giữa hai lần chạy, nên chi phí của việc vá là bằng không về mặt truy vấn.

**Track E.** Vòng lặp trong `evidence/` (`evidence/track-e/*/sweep.json`) dùng 10 seed, 6 chữ ký, 8 bit cao của nonce bằng 0, đường cong `toy32`: bản lỗi khôi phục 10/10 (`success_rate = 1,0`), bản vá 0/10. Cả hai tệp ghi `failures_kept = true` và `claims_rejected = 0`, nghĩa là không có lời khai nào của solver bị evaluator bác bỏ. Với 10/10, khoảng tin cậy Wilson 95% là [0,72; 1,0] — đủ để nói "cấu hình này luôn thành công trong 10 lần thử", nhưng **không** đủ để nói tỉ lệ thành công thật là 1,0. Các cấu hình rộng hơn của sweep (8-bit/4 chữ ký: 0,0 [0; 0,28]; 6-bit/8 chữ ký: 1,0; secp256k1 với 24 và 40 chữ ký) được trình bày ở mục 4.2 và đều giữ lại cả thất bại. Phép đo khử biến (ablation) trên chính chuỗi tấn công lattice — giữ cố định dữ liệu, seed và ngân sách, chỉ gỡ đúng một thành phần — nằm ở mục 4.2.6; nó trả lời câu hỏi mà sweep không trả lời được: thành phần nào của pipeline quyết định kết quả.

**Track F.** Có hai đợt đo trong ngày 19/12/2026 và báo cáo giữ cả hai. Vòng lặp trong `evidence/` (`make cycle TRACK=F`, `evidence/track-f/*/analysis.json`): `vuln` median 2000 ns so với 3960 ns, chênh 1960 ns, CI [1960; 1960], p ≈ 9,6·10⁻⁷⁹, cỡ hiệu ứng 1,96, FP/FN = 0,0/0,0 ở ngưỡng 2980 ns (holdout 200/200, accuracy 1,0, CI [0,981; 1,0]); `ct` chênh 0 ns, p ≈ 0,36, `detected = false`, giới hạn nhạy 40 ns. Đợt đo bằng chứng (`lab.track_f.experiments.evidence_run`, `evidence/track-f/20261219T034715Z/`, xem `docs/experiments/track-f.md`): `vuln` median 1960 ns so với 3960 ns, chênh 2000 ns, CI [2000; 2000], p = 1,19·10⁻⁸², cỡ hiệu ứng 2,0; `ct` chênh 0 ns, p = 0,390. Đợt sau bổ sung những thứ vòng lặp không có: **âm tính đối chứng trên số học P-256 thật** (mục 4.3.5), probe hiệu chuẩn timer (mục 4.3.1) và bảng holdout ở cả bốn ô (mục 4.3.3). Cả hai đợt đều trên host aarch64, không ghim nhân, `host_suitable_for_cve_timing = false`.

Một chi tiết của bản vá trong vòng lặp của `evidence/` cần được đọc đúng: `analysis.json` của target `ct` (`evidence/track-f/20261219T033134Z/analysis.json`) ghi `false_positive_rate = 0,981` và `false_negative_rate = 0,021` tại ngưỡng 3960 ns (khối `fp_fn`, ngưỡng chọn trên tập train **có nhãn**, accuracy 0,485 và **không** kèm CI); còn khối `holdout` (ngưỡng 3940 ns, chế độ **không nhãn**) mới là nơi có `accuracy_ci95 = [0,417; 0,554]`. Ngưỡng 3960 ns ấy trùng với median của **cả hai** lớp (`median0_ns = median1_ns = 3960`), nên bộ phân loại dự đoán bit 1 cho gần như mọi vết; đây là hành vi thoái hoá của một kênh không có tín hiệu, không phải chỉ số chất lượng. Kết quả phát hiện của run ấy vẫn là `not_detected` (trường `after.outcome` trong `evidence/cycles/F-20261219T033134Z/cycle.json`; còn `verdict` của vòng lặp là `fixed_verified`). Đợt đo bằng chứng tách bạch điều này rõ hơn (`evidence/track-f/20261219T034715Z/analysis_ct.json`): khối `holdout` (ngưỡng 3940 ns, chế độ **không nhãn**) báo cáo accuracy 0,49 kèm CI Wilson 95 % ([0,422; 0,559]), còn khối `fp_fn` (ngưỡng 3960 ns chọn trên tập train **có nhãn**) chỉ có FPR/FNR/accuracy và **không** kèm CI — tức ở cả hai run của target `ct`, CI chỉ gắn với khối `holdout` không nhãn.

**Track G.** Vòng lặp trong `evidence/` (`evidence/track-g/*/before_after.json`) dùng sáu fixture thuộc sáu lớp gốc: dưới chính sách `low_s=False, range=True` có đúng một fixture không chuẩn được chấp nhận (`accepted_invalid = ["G-malleable-0"]`), dưới chính sách `low_s=True, range=True` không còn fixture nào lọt, và `regressions = []` — tức bản vá không làm hỏng fixture hợp lệ. Ma trận D5 mở rộng (28 dòng, ba sơ đồ, năm thư viện) khớp ở mọi dòng (`match = true`); tám dòng có `expected` khác `expected_policy`, và đó chính là các dòng minh hoạ khoảng cách giữa chính sách hiện tại và chính sách sau khi vá.

**Baseline A/B/C.** Baseline A dùng 20 trial mỗi ô, và tài liệu `docs/experiments/baseline-a.md` tự ghi rõ 20 trial **chưa đủ** để công bố khoảng tin cậy; báo cáo này giữ nguyên giới hạn đó thay vì tính CI trên 20 mẫu rồi gọi nó là kết luận. Baseline B và C là kiểm chứng toán học (Pohlig–Hellman trên bậc mịn 65 296 = 16·7·11·53; công thức đóng cho nonce dùng lại), nên ở đó vấn đề không phải thống kê mà là evaluator xác minh độc lập.

### 8.4 Trạng thái nghiệm thu theo gate

`docs/experiments/acceptance.md` gộp sáu gate Q1–Q6 (các tệp `Q*.md` riêng lẻ đã bị xoá, nội dung giữ nguyên). Trạng thái tại thời điểm viết:

| Gate | Ngày | Trạng thái | Phần còn lại |
|---|---|---|---|
| Q1 — Chain | 02/12/2026 | **PASS** | Ngoài phạm vi: token fee-on-transfer/rebasing, huỷ order, nhiều pool |
| Q2 — Backend + DApp | 02/12/2026 | **PASS** | UI10/UI11 (dashboard lab) thuộc M9 |
| Q3 — Corpus & tái lập | 03/12/2026 | **PASS** (phần corpus/registry của M8) | Văn bản gate viết khi registry phủ D1–D7; nay phủ D1–D8 |
| Q4 — Bốn track | 02–03/12/2026 | **CONDITIONAL** | Track D, E, G đạt; Track F đạt ở mức phương pháp, phần đo CVE thực trên x86_64 chưa hoàn thành |
| Q5 — CVE historical | 03/12/2026 | **CONDITIONAL** | Đo timing ~300 ns trên x86_64 (witness SECT cho pyca đã đóng ở đợt 15, mục 6.2.3; bản dựng OpenPGP.js đã đóng ở đợt 14, mục 6.5) |
| Q6 — Bàn giao | 03/12/2026 | **CONDITIONAL** | Code bàn giao và văn xuôi mười chương đạt; slide và video demo là phần của tác giả |

Hai lưu ý về cách đọc bảng. Thứ nhất, số test trong từng gate là **ảnh chụp tại ngày của gate đó**, không phải tổng hiện tại. Thứ hai, Q4 ở trạng thái CONDITIONAL không phải vì thiếu bằng chứng cho D/E/G mà vì một hạng mục cụ thể — phép đo timing chuẩn trên host x86_64 — chưa thực hiện được; đợt 18–19/12/2026 đã thu hẹp khoảng trống đó bằng holdout và âm tính đối chứng P-256, nhưng không thay thế được nó.

### 8.5 Kiểm chứng gần nhất

**Phiên 20/12/2026 — các lần đo có log thô đã commit** (host Linux aarch64 có Docker + Foundry + gcc; các lệnh `make test-*` chạy trong image `ecclab/*`). Bộ canh báo cáo, bộ fast, bộ slow, hai test on-chain, `forge test` trong image và native, `make test-ts-c`, `make test-backend`, `make smoke`, stack sống `ecclab-standard` và khoan clean-rebuild đều được chạy lại trên cây `72cf1ed` (commit mã cuối của đợt mười bốn) — bảng dưới đây trích đúng lần chạy ấy. Đợt mười bốn sửa mã, văn xuôi và bộ canh (27 commit sau `221b146`), nên số test của các bộ ấy không còn là số của phiên 19/12; lần chạy lại chính các bộ ấy trên cây đã commit sinh ra tệp này (kèm số test đo được) nằm ở mục 12 của tệp log canh (do commit đóng đợt thêm vào sau commit sinh ra tệp này), sau khi báo cáo được viết nên không trích vào đây được. Commit sinh ra tệp này chỉ sửa văn xuôi và tài liệu — không đụng mã nguồn, không đụng test — nên số test của các bộ trong bảng được kỳ vọng là không đổi so với cây `72cf1ed`. Hai hàng không chạy lại: vòng lặp đề bài giữ số của bốn run `make cycle` lúc 03:31 ngày 19/12 trên commit `2b6c806` vì worktree này không có `runs/` để chạy lại, và bộ bằng chứng `evidence/` giữ `git_commit = 45eb7f4` vì không thể trích xuất lại toàn bộ khi không có `runs/` (hai stdout thô OpenPGP.js của CVE-2019-9155 được lập chỉ mục tăng dần tại chỗ bằng chính hàm `index_cve_raw_logs()` của extractor, khoá `incremental_reindex` trong `evidence/index.json`). So với cây `221b146` (đầu đợt mười bốn), corpus của phiên này đổi ở `data/public-corpus/D7/CVE-2019-9155.json` (`status` `literature_only` → `partially_reproduced`, `tier` `literature_only` → `real_build`, thêm khối `observed` của bản dựng OpenPGP.js 4.2.0), `D7/summary.json` (`partially_reproduced` 3 → 4, `literature_only` 1 → 0), `D8/window.json` (`high_bits`/`low_bits` 122 → 112, ghi chú ở `docs/experiments/corpus.md`) và `registry.json` (hash và kích thước của đúng ba artifact ấy, `generated_at` 19/12 → 20/12). Các lần đo của các phiên trước — 19/12 trên cây `d8a0cfc` (mục 8 của `docs/report/verification/final-tree-guard-2026-12-19.txt`, kèm hash của cây đó), 18/12 và 17/12 — là snapshot lịch sử và giữ nguyên số của chúng. Log thô của các hàng trong bảng: `docs/report/verification/w14-battery-2026-12-20.txt` (bộ canh, bộ fast, bộ slow, hai test on-chain, forge trong image và native, đầu ra `forge test --list`, `make test-ts-c`, bộ corpus chạy riêng, lý do skip, test bị skip của DApp chạy trên bản build, stack sống, `make smoke`, `make test-backend`) và `docs/report/verification/clean-rebuild-drill-w14-2026-12-20.txt` (hàng khoan clean-rebuild); hai hàng không chạy lại giữ log cũ của chúng.

| Bộ | Lệnh | Kết quả |
|---|---|---|
| Bộ canh báo cáo | `pytest -q -p no:cacheprovider lab/tests/test_thesis.py lab/tests/test_no_dangling_refs.py lab/tests/test_manifest.py lab/tests/test_portfolio.py lab/tests/test_ecdlp.py` (trong `ecclab/lab`) | **51 passed** (5,57 s) |
| Python fast | `pytest -q lab/tests` | **792 passed / 1 skipped / 7 deselected** (223,89 s) — skip = `test_track_f_collector.py:46` cần image `ecclab/openssl` |
| Python slow | `pytest -q -m slow lab/tests tests/integration` | **8 passed / 2 skipped / 793 deselected** (270,47 s) — 2 skip = hai test on-chain vì image `ecclab/lab` không có `anvil`/`forge`/`cast` |
| 2 test on-chain (chạy riêng) | `pytest -m slow tests/integration/lab-signer-swap/test_onchain_impact.py` trong `ecclab/lab`, mount thêm Foundry của host | **2 passed** (5,14 s) |
| forge | `sudo -n docker run … ecclab/foundry forge test` (image, forge 1.5.1 — đúng dòng `docker run` của `make test-sol-c` nhưng bỏ cờ `-q`; `make test-sol-c` còn chạy `images-ensure sol-libs` trước đó) · `forge test` native (Foundry 1.11.0) | **60 test pass** · **55 test pass** — cùng một tập 60 test (54 `test_*` + 6 `invariant_*`, 9 suite); `forge test --list` trên host liệt kê đúng 60 tên ấy |
| TS | `make test-ts-c` | DApp **250 test / 39 tệp** + 1 skip (`src/bundle.test.ts` cần `dist/`) + typecheck, backend unit **98 test / 12 tệp** + typecheck, `packages/crypto-vectors` **14 test** · `packages/schemas` **25 test** — test bị skip chạy thật trên bản build thì **251/251** |
| Backend live | `make test-backend` (anvil + Postgres) | **196 test / 26 tệp** (98 unit + 98 live) |
| Smoke | `make smoke` | `SMOKE OK` (router `0x5FbDB2315678afecb367f032d93F642f64180aa3`, pool `0xDc64a140Aa3E981100a9becA4E685f962f0cF6C9`) |
| Khoan clean-rebuild | `bash scripts/ops/clean-rebuild.sh` trên bản clone sạch của `72cf1ed` | thoát 0, `clean-rebuild OK`; fast 792/1/7 (223,54 s), slow 8/2/793 (274,88 s), schemas 25, crypto-vectors 14, DApp 39 tệp / 250 pass + 1 skip, backend unit 12 tệp / 98 test — forge chạy với `-q` nên không in số test |
| Vòng lặp đề bài | `make cycle TRACK=D\|E\|F\|G` | **4/4 `fixed_verified`**, `attack_unchanged = true` — số của bốn run lúc 03:31 ngày 19/12 trên commit `2b6c806` (`runs/cycles/*-20261219T03*`, bản biên tập `evidence/cycles/*-20261219T03*`); **phiên 20/12 không chạy lại `make cycle`** vì worktree không có `runs/` |
| Bộ bằng chứng | `evidence/extract_evidence.py` | **49 mục** (14 `artifact`, 12 `run-manifest`, 10 `cve-raw-log`, 8 `track-f-evidence`, 3 `sweep`, 1 `lattice-profile`, 1 `p256-crt-summary`) trong `evidence/index.json`; `git_commit = 45eb7f42…` (lần trích xuất), `source_runs_git_commit = 2b6c806f…` (commit mà runner ghi lúc chạy), `schema_validated = true` — không run nào chạy lại sau đó (bốn tệp stdout thô — 2 OpenPGP.js của đợt 14 và 2 pyca/cryptography của đợt 15 — được lập chỉ mục lại tại chỗ, khoá `incremental_reindex`) |
| Stack sống | `make lab-up` + `make test-stack-e2e` + `make verify-images` | `stack state OK (project=ecclab-standard, 9 services, edge probe=1)`, `STACK E2E OK`, `image provenance OK` (8/8 image) |

Bảng này trích lần chạy trên cây `72cf1ed`, không phải trên cây sinh ra chính tệp này: báo cáo được sinh lại bởi commit đóng đợt, nên lần chạy lại trên chính cây đã commit sinh ra tệp này (kèm số test đo được) chỉ được ghi ở mục 12 của tệp log canh (do commit đóng đợt thêm vào sau commit sinh ra tệp này). Hai hàng không chạy lại — vòng lặp đề bài và bộ bằng chứng — giữ nguyên số và log của phiên 19/12 vì `runs/` không tồn tại trong worktree này.

Hai con số cần đọc đúng. Thứ nhất, `forge` báo 60 trong image `ecclab/foundry` (forge 1.5.1, đếm từng invariant) và 55 với Foundry 1.11.0 native (gộp cả chiến dịch invariant thành một test) vì **cách đếm invariant**, không phải vì test bị bỏ: cả hai lần chạy đều in đủ 60 dòng `[PASS] <tên test>` với cùng 60 tên (lần chạy native in thêm một dòng `[PASS]` trần cho chính chiến dịch invariant), và `forge test --list` trên host liệt kê đúng 60 tên ấy (54 `test_*` + 6 `invariant_*`, 9 suite). Thứ hai, bộ slow còn 2 test `tests/integration/lab-signer-swap/test_onchain_impact.py` bị skip trong `make test-py-c`: image `ecclab/lab` không có `anvil`/`forge`/`cast`, nên fixture `lab_chain` không tự dựng được chain và skip với lý do cụ thể — đó là skip do môi trường, không phải test đã xanh. Hai test ấy **đã chạy thật** trong cùng image khi mount toolchain Foundry của host: **2 passed** (5,14 s) trên một anvil do fixture tự dựng (deploy + seed bằng `scripts/chain/reset.sh`, teardown sau phiên; **không** phải chain của stack `ecclab-standard`), lệnh và log thô ở `docs/report/verification/w14-battery-2026-12-20.txt`. Bộ test corpus (`test_corpus_registry.py`, `test_corpus_d1_d6.py`, `test_track_e_experiments.py`, `test_corpus_d8.py`) nằm trong 792 test fast ở trên; chạy riêng đúng theo lệnh ghi trong `docs/experiments/corpus.md` thì cho **54 passed / 1 deselected** (26,14 s). Báo cáo này được sinh lại trong cùng container và hai tệp test canh nó (`lab/tests/test_thesis.py`, `lab/tests/test_no_dangling_refs.py`) được chạy trên chính cây đã commit sinh ra tệp này; log của lần chạy ấy (cùng lần chạy lại của bộ fast trên cùng cây) là mục 12 của `docs/report/verification/final-tree-guard-2026-12-19.txt` (do commit đóng đợt thêm vào sau commit sinh ra tệp này).

Thời gian trong bảng là wall-clock nên dao động vài giây giữa các lần chạy trên cùng một cây. Bảng chỉ ghi **lần đo có log thô đã commit**; những lần đo khác trong phiên — kể cả khi chúng cho số gần giống — không được trích dẫn ở đây vì không có log để kiểm lại. Hai hàng không phải lần đo nào: hàng "Bộ bằng chứng" được sinh từ `evidence/index.json` và tự ghi `git_commit`/`source_runs_git_commit`/`schema_validated` của lần trích xuất, còn hàng "Vòng lặp đề bài" lấy số từ bốn run `make cycle` lúc 03:31 ngày 19/12 trên commit `2b6c806` (manifest và `cycle.json` của chúng nằm trong `evidence/cycles/*-20261219T03*`) vì phiên 20/12 **không** chạy lại `make cycle` — worktree không có `runs/`.

**Phiên 19/12/2026** — *snapshot lịch sử, không còn là số hiện hành* (mọi hàng dưới đây đã được đo lại ở phiên 20/12): Python fast 648 passed / 1 skipped / 5 deselected (165,25 s) và slow 6 passed / 2 skipped / 649 deselected (241,34 s) trên cây `d8a0cfc`; 2 test on-chain 2 passed (4,30 s); forge 53 (image) · 48 (native) trên tập 53 test cũ (47 `test_*` + 6 `invariant_*`, 9 suite); DApp 195 test / 32 tệp, backend unit 95 / 11 tệp, backend live 191 / 25 tệp (95 unit + 96 live), `packages/crypto-vectors` 14 test · `packages/schemas` 25 test; bộ test corpus chạy riêng 49 passed / 1 deselected; `make smoke` SMOKE OK. Log thô: mục 8 của `docs/report/verification/final-tree-guard-2026-12-19.txt` (các hàng Python, on-chain, TS và bộ corpus chạy riêng) và `docs/report/verification/final-measurement-2026-12-19.txt` (các hàng còn lại); các lần chạy lại trước đó trong chính phiên 19/12 (`617f636`, `c4700ee`, `de9473e`, `3313ad0`, `03afaeb`, `be2f052`) nằm ở mục 6–7 của cùng tệp log.

**Phiên 18/12/2026** — *snapshot lịch sử, không còn là số hiện hành*: Python fast 542 passed / 1 skipped / 5 deselected (152,13 s), slow 6 passed / 2 skipped; forge 49 (image) · 47 (native) trên tập 49 test cũ (46 unit + 3 invariant); DApp 147 test / 29 tệp; backend unit 89 / 11 tệp và live 180 / 25 tệp; `make smoke` SMOKE OK; 4/4 `fixed_verified`; bộ bằng chứng 36 tệp. Từ phiên 19/12 tập test forge có thêm 3 invariant và 1 unit test, và bộ bằng chứng có 46 mục trong `evidence/index.json`; từ đợt 14 (20/12/2026) bộ bằng chứng có 48 mục — hai stdout thô OpenPGP.js được lập chỉ mục tăng dần tại chỗ bằng chính hàm `index_cve_raw_logs()` của extractor (khoá `incremental_reindex`), còn `git_commit`/`extracted_at` của lần trích xuất giữ nguyên.

**Phiên 17/12/2026 (host không có C compiler, không Docker/forge)** — *snapshot lịch sử, không còn là số hiện hành*: `pytest -q lab/tests -m "not slow"` cho 434 passed / 15 failed / 2 skipped / 5 deselected (15 test hỏng thuộc Track F vì thiếu trình biên dịch C); backend unit 86/86 (11 tệp); DApp 139/139 (28 tệp). Tài liệu cũ ghi `357/48/97/96` đã lỗi thời và không được dùng.

Cần nói rõ ranh giới: các con số trên là **ảnh chụp theo phiên**, không phải bảo đảm. Chúng cho biết trạng thái tại thời điểm đo, và một thay đổi corpus hay một host khác sẽ cho con số khác.

### 8.6 So sánh với mốc công bố: đọc thế nào cho đúng

Bảng **so sánh với mốc công bố** nằm ở chương 4 (sinh từ `MILESTONES` trong generator). Ba quy tắc đọc bảng đó:

1. **Cột số lượng đã công bố là số trích từ bản đề xuất** (`docs/spec/Proposal_Master_Topic14_ECC_Format_v2.docx`; bản đề bài Revised không có các con số này), đã được đối chiếu với bản gốc ngày 20/12/2026 (mục 10.8). Không dùng chúng làm mục tiêu.
2. **Chỉ so sánh khi cùng mô hình rò rỉ và cùng ngưỡng đo.** PuTTY là P-521 với 9 bit thiên lệch; sweep mới nhất của đồ án (mục 4.2.5) cũng là P-521 với 9 bit cao bằng 0, nhưng dùng bộ ký **tổng hợp** của lab chứ không phải bản dựng PuTTY, nên chỉ so sánh được về **cỡ độ** của ngưỡng; sweep cũ là `toy32` với 8 bit và 6 chữ ký, còn `D3-p521-msb9-80` là 80 chữ ký **tổng hợp** ở mức lớp lỗi. Vì vậy đồ án **không tái hiện PuTTY**; nó chỉ minh hoạ cùng một cơ chế.
3. **Với timing, so chiều hướng chứ không so số tuyệt đối.** Trên bộ dữ liệu TPM-FAIL, Minerva giảm số chữ ký cần thiết từ khoảng 40 000 xuống khoảng 900 — đó là **hai phương pháp tấn công trên cùng một bộ dữ liệu**, không phải trước/sau khi vá constant-time, và chính bản đề xuất ghi rằng hai con số ấy lấy từ bản tóm tắt tìm kiếm; đối chiếu bản gốc ngày 20/12/2026 cho thấy cả hai khớp, và con số 900 nằm trong bài Minerva chứ không nằm trong bản arXiv của TPM-FAIL. Track F của đồ án so sánh rò rỉ trước/sau trên **cùng một runner**, với cỡ mẫu 200 mỗi lớp và bộ đếm thô 40 ns. Các con số không cùng thang đo, và báo cáo không đặt chúng cạnh nhau như thể là một.

### 8.7 Những gì thống kê chưa chứng minh được

Danh sách này được giữ ở đây để người đọc không phải tự tìm:

- **Sweep theo số chữ ký `N` đã có** (mục 4.2.5) nhưng nó **không** xác định được một ngưỡng `N` tới hạn: với 10 seed, CI Wilson 95 % của `N = 68` (`[0,0179; 0,4042]`) và `N = 72` (`[0,3968; 0,8922]`) còn chồng nhau, nên báo cáo chỉ nêu "vùng chuyển tiếp nằm giữa `N = 64` và `N = 76`" chứ không kết luận ngưỡng. Đường cong đo trên P-521 với 9 bit cao bằng 0, không phải trên bộ ký của mốc công bố.
- **Bảng thời gian giải lattice, số chiều và `δ`** theo từng mô hình đã có (mục 4.2.5), nhưng **chưa có đối chiếu độc lập cho chính các cột ấy** (ví dụ bằng SageMath): mọi con số của bảng đến từ `fpylll` và bộ ký của lab. Phép đối chiếu bằng công cụ ngoài ở mục 10.10 (BreakingECDSAwithLLL) chỉ kiểm **ứng viên khoá** trên 40 ca của lưới chính và 2 ca E05, không đo lại thời gian, số chiều hay `δ`; công cụ thứ hai mà bản đề xuất nêu tên (bdd-predicate) đã chạy thật ở đợt mười lăm (mục 10.11), cũng chỉ kiểm **ứng viên khoá** và chỉ trên mô hình `msb_zero`. Ngoài ra `δ` đo được mô tả vector cấu trúc `±n·beff·e_m` chứ không phải chất lượng LLL, nên không so sánh được với con số ~1,02 của lattice ngẫu nhiên.
- **Phép đo chuẩn ~300 ns trên x86_64 có ghim nhân** chưa thực hiện (mục 4.3.6 và mục 6.4); kết quả null ở OpenSSL là null **của phép đo mức phát hiện trên host aarch64**, không phải bằng chứng rằng CVE-2024-13176 không quan sát được.
- **Ghép CRT trên receiver P-256 thật đã chạy** (mục 4.1.4) nhưng mới phủ 84,118 bit trên 256: `d = null` ở cả ba receiver, còn ≈ 2^171,882 ứng viên, và khôi phục đầy đủ đòi hỏi modulus ≥ `n`. Bản x-only chỉ ghim được 1/19 bậc vì 18 bậc lẻ cho tập `{d mod r, −d mod r}`.
- **Sweep Q của Track D** (mục 4.1.5) chỉ có mười trial mỗi ô, nên một ô 0/10 hay 10/10 vẫn mang khoảng tin cậy rộng; bảng chỉ khoanh được khoảng chuyển tiếp mà ghi chú sinh kèm bảng nêu ra, không xác định được ngưỡng bên trong khoảng đó. Bản vá không được đo trong sweep này (nó không bao giờ khôi phục được khoá), nên sweep nói về chi phí truy vấn của **bản lỗi**, không phải về hiệu quả của bản vá.
- **Baseline A với 20 trial mỗi ô** chưa đủ để công bố khoảng tin cậy, theo chính tài liệu của baseline đó.
- **Cách ly solver của Track E/F/G** là trong cùng tiến trình (giới hạn L4, mục 7.3); evaluator vẫn xác minh bằng toán, nhưng đây không phải sandbox.

Một hạng mục (phép đo x86_64) có marker `<!-- PENDING:... -->` tại đúng chỗ nó thuộc về trong văn xuôi, và phụ lục liệt kê đầy đủ; sáu hạng mục còn lại là giới hạn phương pháp chứ không phải con số còn thiếu, nên không có marker. Hạng mục witness SECT trên binary pyca đã đóng ở đợt 15 (mục 6.2.3) nên không còn ở danh sách này.

## 9. Kết luận

Đóng góp, giới hạn (host Linux aarch64 không đủ chuẩn ~300 ns cho CVE timing; P-521 recovery compute-bound; OpenSSL mới đo detection-level null trong D6, dossier `blocked`), hướng mở rộng.

### 9.1 Đóng góp của đồ án

Đồ án đặt ra một câu hỏi rất hẹp: một lỗi triển khai ECC có thể được **tái lập, đo, vá và kiểm chứng lại** trong một phòng thí nghiệm đóng, đến mức nào? Bảy đóng góp dưới đây là câu trả lời, và mỗi đóng góp đều gắn với một chương mà người đọc có thể tự kiểm tra.

1. **Bốn track tấn công có vòng lặp đề bài đầy đủ (chương 4, chương 8).** Track D (invalid-curve / small-subgroup trên receiver ECDH), Track E (rò rỉ nonce ECDSA và HNP), Track F (kênh phụ thời gian) và Track G (chính sách xác minh chữ ký) đều chạy theo cùng một vòng lặp: tấn công trên hồ sơ lỗi → đổi **một** tệp tham số sang hồ sơ `fixed` → tấn công lại với solver, corpus, seed và ngân sách giữ nguyên. Cả bốn vòng lặp trong `evidence/` đều cho verdict `fixed_verified`, và `attack_unchanged = true` ở cả bốn. Giá trị của đóng góp này không nằm ở chữ `fixed_verified`, mà ở chỗ chỉ có một biến thay đổi giữa hai lần chạy.

2. **Một corpus công khai có nhãn, có băm và tự kiểm chứng (chương 7).** Corpus `D1–D8` gồm 25 artifact (số đếm sinh từ `data/public-corpus/registry.json`), mỗi artifact ghi `sha256`, `size` và `media_type`; nhãn chỉ có ba giá trị (`synthetic`, `historical`, `ctf-style`) và được kiểm bằng enum của schema. Registry được tái sinh bằng lệnh và có test dựng lại rồi so với bản đã commit, nên "corpus bị lệch khỏi registry" là một lỗi build chứ không phải một rủi ro âm thầm.

3. **Một bộ quy tắc trạng thái trung thực cho 7 hồ sơ CVE (chương 6).** Bảy hồ sơ D7 cho kết quả 3 `reproduced`, 3 `partially_reproduced`, 0 `literature_only`, 1 `blocked`. Trạng thái được **suy ra** từ trường dữ liệu của dossier, không phải gõ tay; và ba hồ sơ `partially_reproduced` nói thẳng giới hạn của mình: PuTTY tái lập **lớp lỗi** bằng dữ liệu synthetic, go-jose được thử trên **bản dựng thật** nhưng chỉ đạt partial vì `crypto/elliptic` của stdlib chặn lại trước khi khai thác trọn vẹn, còn OpenPGP.js đo được oracle residue trên bản dựng thật mà không thử khôi phục trọn khoá. Đây là đóng góp về phương pháp: nó cho phép một báo cáo nói "tôi chưa làm được" mà vẫn hữu ích.

4. **Một quy trình tách bằng chứng để commit (mục 7.7, phụ lục 10.1).** `evidence/extract_evidence.py` áp dụng 8 quy tắc mà chính script liệt kê trong docstring của nó, dừng ngay khi một quy tắc bị vi phạm, và tạo ra `evidence/` gồm **49 mục** (14 `artifact`, 12 `run-manifest`, 10 `cve-raw-log`, 8 `track-f-evidence`, 3 `sweep`, 1 `lattice-profile`, 1 `p256-crt-summary`) không chứa ground truth, không chứa đường dẫn tuyệt đối và không chứa khoá bí mật. Trước đó, toàn bộ bằng chứng chạy thật chỉ tồn tại trên host đo.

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
5. **Hạng mục CVE còn mở**: hồ sơ OpenPGP.js đã có bản dựng và oracle residue từ đợt 14 (mục 6.5), phần còn lại của nó là ghép CRT tới khi tích các bậc đủ lớn; witness off-subgroup trên binary pyca (SECT) đã đóng ở đợt 15 (mục 6.2.3).
6. **Đưa `make cycle`, `make report` và `make dashboard` vào CI**, dựng stack thật cho cả bốn hồ sơ lỗi, và ghim image theo digest thay vì theo tag.
7. **Mở rộng D8 với đường tấn công khôi phục trạng thái bộ sinh** (ví dụ MT19937), tách khỏi bài toán thiên lệch nonce hiện có.

### 9.5 Lời kết

Đồ án này không tuyên bố đã phá một đường cong chuẩn hay một sản phẩm thật. Nó tuyên bố một điều hẹp hơn và kiểm chứng được: trong một phòng thí nghiệm đóng, bốn lớp thất bại triển khai ECC — kiểm tra điểm, sinh nonce, thời gian thực thi và chính sách xác minh — có thể được tái lập, đo trước và sau khi vá trên cùng một ngân sách, và sự khác biệt trước/sau có thể được quy về **một** tệp tham số. Ở đó, những gì còn thiếu được ghi bằng marker thay vì được lấp bằng ước lượng; và những gì đã đo được đều dẫn tới một artifact mà người đọc có thể tự kiểm tra.

## 10. Phụ lục: bằng chứng

Chỉ mục bằng chứng: `evidence/` (bản biên tập trong repo của `runs/<run_id>/`, manifest + artifact công khai, không ground truth), `data/public-corpus/D7/*.json`, `registry.json`, gate docs `docs/experiments/acceptance.md` (và `track-*.md`), ADR `docs/adr/`. Dashboard chỉ đọc: `lab.reporting.dashboard`.

### 10.1 Chỉ mục bằng chứng trong `evidence/`

`evidence/` là bản biên tập của `runs/` (mục 7.7). Bảng dưới đây **không được gõ tay**: `lab/reporting/thesis.py` sinh nó trực tiếp từ `evidence/index.json` khi chạy `python -m lab.reporting.thesis`, nên nó không thể lệch khỏi index. Index có **49 mục** (14 `artifact`, 12 `run-manifest`, 10 `cve-raw-log`, 8 `track-f-evidence`, 3 `sweep`, 1 `lattice-profile`, 1 `p256-crt-summary`), tổng dung lượng **96 019 byte**; `extracted_at = 2026-12-19T07:09:30Z`, `git_commit = 45eb7f42…` (nguồn `env GIT_COMMIT`), `source_runs_git_commit = 2b6c806f…`, `schema_validated = true`. Chuỗi `selection` của index ghi: “cycle mới nhất theo tên của mỗi track D/E/F/G + hai run phía của nó + sweep N P-521 mới nhất + sweep Q Track D mới nhất + lưới E05 Track E mới nhất + hồ sơ lattice Track E mới nhất + bằng chứng Track F của run không có manifest mới nhất + stdout thô của các CVE reproduction + bản tóm tắt đã biên tập của lần chạy CRT P-256 mới nhất”. Index được cập nhật **tăng dần** vào `2026-12-21T10:43:40Z` cho phạm vi `cve-raw-log` (4 mục được lập chỉ mục lại tại chỗ), KHÔNG trích xuất lại toàn bộ; index tự ghi lý do: “Đợt 15 dựng witness off-subgroup thật cho CVE-2026-26007 và đo lại sau khi sửa probe (bậc của witness được đo bằng `k·P == O`; `accepted` nhìn cả ba đường nạp): stdout thô của pyca/cryptography 45.0.0 và 46.0.5 được ghi lại. Bốn tệp ở trên — hai stdout OpenPGP.js của đợt 14 (nội dung không đổi) và hai stdout pyca/cryptography của đợt 15 — được lập chỉ mục lại tại chỗ bằng `index_cve_raw_logs()`, đúng hàm mà một lần trích xuất toàn bộ dùng cho loại mục này, nên hash và kích thước khớp với tệp đang nằm trên đĩa. Mọi mục khác vẫn đến từ lần trích xuất ghi ở trên.”. Người đọc có thể kiểm lại bằng `sha256sum` trên từng tệp; `evidence/index.json` ghi cả `source_sha256` (băm tệp nguồn: tệp trong `runs/` với mọi mục không phải `cve-raw-log`, chính tệp stdout thô trong `evidence/cve/` với các mục `cve-raw-log`, quy tắc 8) lẫn `sha256` (bản đã biên tập; trùng `source_sha256` ở các mục `cve-raw-log`, vì tệp ấy tự là nguồn của chính nó nên không có gì để biên tập).

| # | đường dẫn trong `evidence/` | loại | kích thước (byte) | run / hồ sơ / kết quả |
|---:|---|---|---:|---|
| 1 | `cve/CVE-2015-7940/bcprov-1.50.stdout.json` | cve-raw-log | 47 | — |
| 2 | `cve/CVE-2015-7940/bcprov-1.51.stdout.json` | cve-raw-log | 60 | — |
| 3 | `cve/CVE-2016-9121/go-jose-1.0.3.stdout.json` | cve-raw-log | 142 | — |
| 4 | `cve/CVE-2016-9121/go-jose-1.0.4.stdout.json` | cve-raw-log | 303 | — |
| 5 | `cve/CVE-2019-9155/openpgp-4.2.0.stdout.json` | cve-raw-log | 5921 | — |
| 6 | `cve/CVE-2019-9155/openpgp-4.3.0.stdout.json` | cve-raw-log | 6176 | — |
| 7 | `cve/CVE-2026-26007/pyca-cryptography-45.0.0.stdout.json` | cve-raw-log | 2982 | — |
| 8 | `cve/CVE-2026-26007/pyca-cryptography-46.0.5.stdout.json` | cve-raw-log | 3389 | — |
| 9 | `cve/CVE-2026-33895/node-forge-1.3.3.stdout.json` | cve-raw-log | 47 | — |
| 10 | `cve/CVE-2026-33895/node-forge-1.4.0.stdout.json` | cve-raw-log | 48 | — |
| 11 | `cycles/D-20261219T033130Z/cycle.json` | artifact | 963 | — |
| 12 | `cycles/D-20261219T033130Z/manifest.json` | run-manifest | 1164 | `D-20261219T033130Z-3065da` — D / `cycle` / `fixed_verified` |
| 13 | `cycles/E-20261219T033132Z/cycle.json` | artifact | 937 | — |
| 14 | `cycles/E-20261219T033132Z/manifest.json` | run-manifest | 1161 | `E-20261219T033132Z-20464b` — E / `cycle` / `fixed_verified` |
| 15 | `cycles/F-20261219T033134Z/cycle.json` | artifact | 996 | — |
| 16 | `cycles/F-20261219T033134Z/manifest.json` | run-manifest | 1232 | `F-20261219T033134Z-a944b9` — F / `cycle` / `fixed_verified` |
| 17 | `cycles/G-20261219T033136Z/cycle.json` | artifact | 1065 | — |
| 18 | `cycles/G-20261219T033136Z/manifest.json` | run-manifest | 1221 | `G-20261219T033136Z-297770` — G / `cycle` / `fixed_verified` |
| 19 | `track-d/20261219T033129Z/comparison.json` | artifact | 396 | — |
| 20 | `track-d/20261219T033129Z/manifest.json` | run-manifest | 1622 | `D-20261219T033129Z-8de5f6` — D / `D_missing_validation` / `recovered` |
| 21 | `track-d/20261219T033130Z/comparison.json` | artifact | 436 | — |
| 22 | `track-d/20261219T033130Z/manifest.json` | run-manifest | 1548 | `D-20261219T033130Z-2ad0a5` — D / `fixed` / `blocked` |
| 23 | `track-d/20261219T033546Z/sweep_q.json` | sweep | 1186 | — |
| 24 | `track-d/20261219T033549Z/p256_crt_summary.json` | p256-crt-summary | 4334 | — |
| 25 | `track-e/20261219T033132Z-2/manifest.json` | run-manifest | 1535 | `E-20261219T033132Z-aa8fb0` — E / `fixed` / `blocked` |
| 26 | `track-e/20261219T033132Z-2/sweep.json` | artifact | 1322 | — |
| 27 | `track-e/20261219T033132Z/manifest.json` | run-manifest | 1587 | `E-20261219T033132Z-26c486` — E / `E_nonce_bias` / `recovered` |
| 28 | `track-e/20261219T033132Z/sweep.json` | artifact | 1313 | — |
| 29 | `track-e/20261219T033612Z/sweep.json` | sweep | 2118 | — |
| 30 | `track-e/20261219T034636Z/sweep_n.json` | sweep | 1631 | — |
| 31 | `track-e/20261219T034702Z/lattice_profile.json` | lattice-profile | 5874 | — |
| 32 | `track-f/20261219T033133Z/analysis.json` | artifact | 1628 | — |
| 33 | `track-f/20261219T033133Z/collection.json` | artifact | 450 | — |
| 34 | `track-f/20261219T033133Z/manifest.json` | run-manifest | 1868 | `F-20261219T033133Z-a21620` — F / `F_vulnerable_build` / `detected` |
| 35 | `track-f/20261219T033134Z/analysis.json` | artifact | 1765 | — |
| 36 | `track-f/20261219T033134Z/collection.json` | artifact | 448 | — |
| 37 | `track-f/20261219T033134Z/manifest.json` | run-manifest | 1807 | `F-20261219T033134Z-240294` — F / `fixed` / `not_detected` |
| 38 | `track-f/20261219T034715Z/analysis.json` | track-f-evidence | 1628 | — |
| 39 | `track-f/20261219T034715Z/analysis_ct.json` | track-f-evidence | 1762 | — |
| 40 | `track-f/20261219T034715Z/collection.json` | track-f-evidence | 450 | — |
| 41 | `track-f/20261219T034715Z/collection_ct.json` | track-f-evidence | 448 | — |
| 42 | `track-f/20261219T034715Z/fixed_retest.json` | track-f-evidence | 356 | — |
| 43 | `track-f/20261219T034715Z/holdout.json` | track-f-evidence | 5178 | — |
| 44 | `track-f/20261219T034715Z/p256_control.json` | track-f-evidence | 18670 | — |
| 45 | `track-f/20261219T034715Z/probe.json` | track-f-evidence | 1520 | — |
| 46 | `track-g/20261219T033136Z-2/before_after.json` | artifact | 962 | — |
| 47 | `track-g/20261219T033136Z-2/manifest.json` | run-manifest | 1607 | `G-20261219T033136Z-dca4a1` — G / `fixed` / `enforced` |
| 48 | `track-g/20261219T033136Z/before_after.json` | artifact | 1042 | — |
| 49 | `track-g/20261219T033136Z/manifest.json` | run-manifest | 1674 | `G-20261219T033136Z-0a7b25` — G / `G_weak_policy` / `accepted_invalid` |

Hai điều cần nói thêm về bảng này. Thứ nhất, cột "run / hồ sơ / kết quả" chỉ có ở các mục `run-manifest`; các mục còn lại (`artifact`, `sweep`, `lattice-profile`, `track-f-evidence`, `cve-raw-log`) là nội dung mà manifest trỏ tới, hoặc — với bốn loại cuối — artifact không có manifest: `sweep`, `lattice-profile` và `track-f-evidence` là artifact độc lập được chọn theo danh sách cho phép (quy tắc 6 ở mục 7.7), còn `cve-raw-log` là stdout thô của chính bản dựng thật mà script chỉ lập chỉ mục (quy tắc 8). Thứ hai, mười hai manifest gồm bốn vòng lặp `cycle` và hai run phía của mỗi track D/E/F/G — đúng như quy tắc chọn lọc trong `extract_evidence.py`; các tệp còn lại đến từ sweep `N` và sweep `Q` của Track D, lưới E05 của Track E, hồ sơ lattice, run bằng chứng Track F mới nhất, và bảy tệp stdout thô trong `evidence/cve/`. Thứ ba, `run_id` của mười hai manifest đó là id **tổng hợp** của thư mục artifact (hậu tố suy từ `sha256` của `comparison.json` nguồn, hoặc từ đường dẫn thư mục run khi không có `comparison.json`), không phải `run_id` của run oracle đã sinh ra artifact: `comparison.json` mới ghi `run_id`/`run_dir` của run oracle (ví dụ `D-20261219T033128Z-d074dd`), còn ánh xạ từ id tổng hợp sang thư mục nguồn nằm ở `_rel_dir` trong `evidence/run-index.json`.

### 10.2 Danh sách marker `PENDING`

Báo cáo dùng marker `<!-- PENDING:<khóa> -->` tại đúng chỗ một con số chưa tồn tại trong repo. Bảng dưới đây được **sinh tự động** từ chính văn xuôi khi chạy `python -m lab.reporting.thesis`, nên nó luôn khớp với nội dung báo cáo: khi một marker được thay bằng số thật, nó tự biến mất khỏi bảng này.

| marker | chương | nội dung còn thiếu |
|---|---|---|
| `<!-- PENDING:track-f-x86-64-pinned -->` | 4, 6 | Phép đo chuẩn ở mức ~300 ns trên host Linux x86_64 có ghim nhân và tắt turbo (mục 4.3.6 và mục 6.4). |

Mỗi marker là một hạng mục mở có chủ ý, không phải một lỗi biên tập: con số tương ứng chưa được đo trong repo, nên báo cáo ghi thiếu thay vì ước lượng. Người điều phối có thể thay một marker bằng số đo thật và sinh lại báo cáo; không cần sửa phụ lục bằng tay.

### 10.3 Lệnh tái sinh và kiểm chứng báo cáo

Báo cáo được sinh bằng một lệnh duy nhất trong container lab:

```bash
sudo -n docker run --rm --init --user 1001:1001 -v "$PWD":/w -w /w \
  ecclab/lab python -m lab.reporting.thesis
```

Generator đọc `docs/report/prose/*.md` theo tiền tố số của tên tệp (một tệp cho mỗi chương), thay các token dữ liệu trong văn xuôi — phạm vi corpus, số hồ sơ CVE, số hồ sơ theo từng trạng thái — bằng số đọc từ `data/public-corpus/registry.json` và `data/public-corpus/D7/`, dựng bảng ở mục 10.2 từ chính các marker còn lại trong văn xuôi, rồi **dừng lại với lỗi** nếu còn sót bất kỳ token nào chưa được thay. Nhờ vậy **không con số nào trong các bảng và token sinh tự động** là hằng số gõ tay: nó đến từ artifact, và nếu artifact đổi thì báo cáo đổi theo. Các bảng số ở đầu mỗi chương (run summary, vòng lặp `cycle`, mốc công bố, work factor, trạng thái CVE, so sánh vulnerable/fixed, registry, hình) được sinh từ artifact và giữ nguyên; văn xuôi nằm **sau** chúng nên đọc như lời bình cho các bảng đó.

Văn xuôi vẫn **gõ tay** các con số của lời bình, nên mỗi con số như vậy phải kèm nguồn đọc lại được: một artifact đã commit, một bảng sinh tự động ở ngay trên đó, hoặc một log trong `docs/report/verification/`. Bảng CRT P-256 ở mục 4.1.4 trước đây chỉ dựng lại được từ `runs/` (bị `.gitignore`); nay nó được sinh tự động từ `evidence/track-d/*/p256_crt_summary.json` — bản tóm tắt đã biên tập mà `evidence/extract_evidence.py` lấy theo danh sách trường cho phép — và khi bản tóm tắt chưa có trong `evidence/` thì generator in dòng báo thiếu chứ không in số. Số test canh báo cáo ở cuối mục này cũng vậy: generator đếm nó từ chính tệp test.

Hai tệp test canh báo cáo:

```bash
sudo -n docker run --rm --init --user 1001:1001 -v "$PWD":/w -w /w \
  ecclab/lab pytest -q -p no:cacheprovider \
  lab/tests/test_thesis.py lab/tests/test_no_dangling_refs.py
```

`test_thesis.py` kiểm đủ mười tiêu đề chương, tiêu đề chương CVE được suy ra từ số dossier trên đĩa, bảng trạng thái có `reproduced | 2`, bảng mốc công bố kèm phạm vi trung thực, và báo cáo không chứa chuỗi khoá riêng. `test_no_dangling_refs.py` quét **mọi** tệp văn bản trong repo — kể cả văn xuôi và `report.md` — để chặn tham chiếu tới các đường dẫn đã xoá và chặn từ vựng hồ sơ cũ.

Hai tệp đó hiện có 19 test (16 trong `test_thesis.py` và 3 trong `test_no_dangling_refs.py`); con số này do generator đếm từ chính hai tệp test trên đĩa (`def test_`) chứ không gõ tay, nên nó không thể lệch khỏi tệp test. Kết quả của lần chạy trên cây đã commit sinh ra chính tệp này — container `ecclab/lab`, sau khi `report.md` đã được sinh lại và commit — được ghi ở mục 9 của `docs/report/verification/final-tree-guard-2026-12-19.txt` (do commit đóng đợt thêm vào sau commit sinh ra tệp này), kèm hash của cây mà nó đo; mục 8 là lần chạy trước đó trên `d8a0cfc`. Cả hai mục đều ghi lần chạy lại của bộ fast trên cùng cây, và bộ canh báo cáo không bỏ qua test nào.

Nếu corpus được tái sinh (`python -m lab.corpus.d2_benchmark`, `python -m lab.corpus.d6_timing`, `python -m lab.corpus.d8_low_entropy`, `python -m lab.corpus.registry`), báo cáo phải được sinh lại theo lệnh trên, vì bảng registry và các số đếm được đọc từ artifact.

### 10.4 Hạ tầng đã kiểm chứng

Các phát biểu dưới đây là kết quả của phiên kiểm chứng trên host, không phải suy ra từ tệp cấu hình:

- **Stack `ecclab-standard` gồm chín service**: `chain`, `deployer`, `api`, `relayer`, `indexer`, `lab-runner`, `dashboard`, `db`, `edge`; phiên kiểm chứng đã dựng stack thật và ghi nhận chín container của nó. `deployer` là job một lần (`restart: "no"`), nó thoát sau khi deploy và seed xong, nên một lần `docker ps` sau đó có thể chỉ còn tám container đang chạy cùng container `deployer` ở trạng thái đã thoát.
- **Chỉ `edge` publish cổng**, mặc định trên loopback `127.0.0.1:8443`; các container gắn mạng nội bộ không có `PortBindings`.
- **Năm vùng tin cậy**: `edge` (không nội bộ, tắt IP masquerade), `front`, `app`, `rpc`, `lab` (đều `internal: true`). `lab-runner` nằm trên `lab` + `rpc`, `db` trên `app`, `chain` trên `rpc`.
- **Provenance của image**: `make lab-up` ghi digest nội dung của từng image lab vào `runtime/image-pins.env` và chuyển tiếp cho `lab-runner` để ghi vào manifest; `make verify-images` so digest đã ghi với image của container đang chạy và báo `DRIFT` nếu khác. Trong phiên 18/12, `make lab-up` từng ghi pin **rồi mới** build lại image `ecclab/backend` ở bước `up -d --build` (ba service dùng chung một image, và mỗi lần build Dockerfile này cho một image id khác), nên pin mô tả một image không ai chạy và `verify-images` báo `DRIFT` ngay sau khi dựng stack. Recipe nay bỏ `--build` ở bước `up` (build đã xong ở bước trước) và tự gọi `make verify-images` trước khi in `up`; lần dựng stack cuối cùng của phiên báo `image provenance OK` cho cả bốn service.
- **Bảng kết quả trong DApp**: `make dashboard` ghi `apps/dapp/public/lab/lab-runs.json` (kèm `figures/`), thư mục này được mount chỉ đọc vào `edge` tại `/usr/share/nginx/html/lab`; nó là mount, không phải image, nên một vòng lặp mới hiện ra mà không cần dựng lại `ecclab/edge`.
- **Môi trường đo và sinh corpus**: `Linux-7.0.0-1013-oracle-aarch64-with-glibc2.36`, Python 3.12.16, `gcc (Debian 12.2.0-14+deb12u1) 12.2.0`; bộ đếm thời gian `clock_gettime(CLOCK_MONOTONIC)` với độ phân giải đo được 40,00 ns.

### 10.5 Ghi chú sử dụng có trách nhiệm

Ghi chú đầy đủ nằm ở `docs/report/responsible-use.md`; dưới đây là bản tóm tắt theo đúng nội dung tệp đó.

- **Phạm vi.** Mọi mã tấn công chỉ nhắm vào chain lab cục bộ (anvil, `chainId 31337`), token không có giá trị (`LBA`, `LBB`), khoá dev công khai của anvil và các target do repo tự dựng. Không có target ngoài lab, không có tài sản thật, không thu thập dữ liệu người dùng.
- **Ranh giới an toàn.** Lỗi chỉ bật qua `deploy/profiles/<profile>.yaml` do người vận hành chọn lúc dựng môi trường; DApp không có nút đổi hồ sơ (test `test_dapp_has_no_fault_toggle`). Ground truth nằm ở `runtime/truth/` với quyền `0700`, chỉ evaluator đọc; solver nhận input đã lọc. Corpus ghi rõ nhãn `historical` / `synthetic` / `ctf-style`. Hồ sơ CVE chỉ được mô tả qua dossier D7 và adapter; không phát hành exploit cho sản phẩm thật.
- **Không tuyên bố quá mức.** Track D chỉ phá tính bí mật của envelope, không lấy được khoá ví. Track F có hai mức nghiệm thu — phát hiện rò rỉ và khôi phục khoá — và không gộp. Các mốc công bố (PuTTY ~60, Minerva, TPM-FAIL) là trích dẫn từ đề bài, không phải kết quả đo của đồ án.
- **Khi phát hiện lỗi thật ngoài phạm vi.** Dừng thử nghiệm, không công khai, ghi tối thiểu thông tin (phiên bản, điều kiện, tác động ước lượng, không kèm secret), báo người hướng dẫn và báo cáo riêng tư cho nhà bảo trì theo quy trình disclosure của họ trước khi đưa vào báo cáo.
- **Khoá và dữ liệu.** Khoá dùng một lần cho demo và bị xoá sau nghiệm thu; không commit secret, image chứa secret hay volume chứa secret. Tệp secret trên host không phải HSM/KMS.

### 10.6 Bảng thuật ngữ

| Thuật ngữ | Nghĩa trong báo cáo này |
|---|---|
| ECDLP | Bài toán logarit rời rạc trên đường cong elliptic: cho `P` và `Q = k·P`, tìm `k`. |
| ECDH | Trao đổi khoá Diffie–Hellman trên đường cong elliptic; trong repo, nó nằm trong envelope JWE. |
| ECDSA | Sơ đồ chữ ký số trên đường cong elliptic; nonce `k` của mỗi chữ ký là bí mật sống còn. |
| Ed25519 | Sơ đồ chữ ký trên đường cong Edwards, dùng nonce tất định; xuất hiện ở Track G và ma trận D5. |
| X25519 | Họ phép toán trao đổi khoá trên đường cong Montgomery; có bộ quy tắc kiểm tra đầu vào riêng (mục 3.7). |
| Nonce | Số dùng một lần cho mỗi chữ ký ECDSA; rò rỉ hay thiên lệch nonce là điều kiện của Track E. |
| RFC 6979 | Cách sinh nonce tất định từ khoá và thông điệp; được dùng làm đối chứng âm trong D3 và D8. |
| HNP | Hidden Number Problem: bài toán khôi phục số ẩn từ các giá trị gần đúng, cơ sở của Track E. |
| Lattice | Lưới các tổ hợp nguyên của một cơ sở; rút gọn lưới cho nghiệm ngắn của HNP. |
| LLL / BKZ | Hai thuật toán rút gọn lưới; đồ án dùng LLL (fpylll 0.6.4), BKZ bị loại ở Track E+. |
| Kannan embedding | Kỹ thuật nhúng bài toán tìm vector ngắn vào lưới để rút gọn. |
| CRT | Định lý phần dư Trung Hoa; dùng để ghép các residue thu được từ nhóm con bậc nhỏ (Track D). |
| Pohlig–Hellman | Thuật toán giải ECDLP khi bậc nhóm mịn; nền tảng của Baseline B. |
| Invalid-curve | Điểm nằm ngoài đường cong nhưng vẫn được chấp nhận, khiến phép nhân rơi vào nhóm bậc nhỏ. |
| Small-subgroup | Nhóm con bậc nhỏ của đường cong; rò rỉ thông tin qua đó. |
| Oracle | Giao diện trả lời có/không cho một truy vấn; Track D đếm số truy vấn oracle. |
| Timing side-channel | Kênh phụ thời gian: thời gian thực thi phụ thuộc vào giá trị bí mật. |
| Constant-time | Thực thi có thời gian không phụ thuộc vào giá trị bí mật. |
| Holdout | Tập dữ liệu tách riêng, không dùng để học ngưỡng, chỉ dùng để chấm điểm. |
| Cỡ hiệu ứng | Độ lớn của khác biệt giữa hai lớp, báo cáo trước p-value. |
| Mann–Whitney U | Kiểm định không tham số so hai phân phối; dùng cho chênh lệch thời gian. |
| Khoảng tin cậy Wilson | Khoảng tin cậy cho tỉ lệ, ổn định với mẫu nhỏ và tỉ lệ 0 hoặc 1. |
| FP / FN | Tỉ lệ dương tính giả và âm tính giả của một bộ phân loại. |
| Giới hạn nhạy | Chênh lệch nhỏ nhất mà phép đo có thể phân biệt được ở cấu hình đã cho. |
| Ground truth | Dữ liệu đáp án (khoá, nonce) giữ ngoài tầm tay của solver. |
| Manifest | Tệp `manifest.json` ghi metadata của một run: track, hồ sơ, kết quả, môi trường. |
| Cycle | Vòng lặp đề bài: chạy tấn công trên hồ sơ lỗi, đổi tham số, chạy lại, chấm verdict. |
| Profile | Tệp tham số triển khai trong `deploy/profiles/`; lỗi chỉ bật qua hồ sơ. |
| `W_eff` | Work factor hiệu dụng: thành phần yếu nhất quyết định chi phí tấn công; là số mô hình. |
| JWE | JSON Web Encryption; envelope mã hoá dùng ECDH trong sản phẩm. |
| EIP-712 | Chuẩn ký dữ liệu có cấu trúc trên EVM; cơ sở của chống phát lại trong Router. |
| Malleability | Tính dẻo của chữ ký: nhiều chữ ký hợp lệ cho cùng một thông điệp (ví dụ `s` và `n − s`). |
| Low-s | Quy tắc chuẩn hoá `s` về nửa nhỏ của bậc đường cong; một control của Track G. |
| CSPRNG | Bộ sinh số ngẫu nhiên mật mã; đối chứng âm trong D8. |

### 10.7 Tài liệu tham khảo

Đề bài (bản Revised, mục 19 "References and Technical Sources") liệt kê 19 nguồn và yêu cầu ghi lại ngày truy xuất cùng phiên bản affected/fixed chính xác của những gì dùng trong thí nghiệm. Bảng dưới đối chiếu từng nguồn với báo cáo này; nguồn không được dùng vẫn nằm trong danh sách và được ghi rõ là không dùng.

| # | Nguồn (theo đề bài) | URL | Dùng ở đâu trong báo cáo này |
|---|---|---|---|
| [1] | RFC 6090 — McGrew, Igoe, Salter (IETF, 2011) | https://www.rfc-editor.org/rfc/rfc6090 | không dùng |
| [2] | FIPS 186-5 — NIST (2023) | https://doi.org/10.6028/NIST.FIPS.186-5 | mục 2.3 |
| [3] | SP 800-186 — NIST (2023) | https://doi.org/10.6028/NIST.SP.800-186 | không dùng |
| [4] | SP 800-56A Rev.3 — NIST (2018) | https://csrc.nist.gov/pubs/sp/800/56/a/r3/final | không dùng |
| [5] | RFC 7748 — Langley, Hamburg, Turner (IETF, 2016) | https://www.rfc-editor.org/rfc/rfc7748 | mục 3.7 |
| [6] | RFC 6979 — Pornin (IETF, 2013) | https://www.rfc-editor.org/rfc/rfc6979 | mục 4.2, 7.2, 7.8, 10.6 |
| [7] | RFC 8032 — Josefsson, Liusvaara (IETF, 2017) | https://www.rfc-editor.org/rfc/rfc8032 | không dùng |
| [8] | CVE-2015-7940 — NVD (Bouncy Castle) | https://nvd.nist.gov/vuln/detail/CVE-2015-7940 | bảng đầu chương 6, mục 6.1, 6.2, 10.1 |
| [9] | CVE-2016-9121 — NVD (go-jose) | https://nvd.nist.gov/vuln/detail/CVE-2016-9121 | bảng đầu chương 6, mục 6.1, 6.3, 7.8, 10.1 |
| [10] | CVE-2019-9155 — NVD (OpenPGP.js) | https://nvd.nist.gov/vuln/detail/CVE-2019-9155 | bảng đầu chương 6, mục 6.1, 6.5, 6.7, 7.8, 10.1 |
| [11] | CVE-2024-31497 — NVD/CERT-EU (PuTTY) | https://nvd.nist.gov/vuln/detail/CVE-2024-31497 | bảng mốc công bố, mục 4.2, 4.6, bảng đầu chương 6, 6.1, 6.3, 7.2, 7.8 |
| [12] | CVE-2024-13176 — OpenSSL Security Advisory (2025) | https://www.openssl.org/news/vulnerabilities/ | mục 4.3, bảng đầu chương 6, 6.1, 6.4, 6.7, 7.2, 8.7 |
| [13] | CVE-2024-1544 — NVD (wolfSSL) | https://nvd.nist.gov/vuln/detail/CVE-2024-1544 | mục 4.2 (nhắc theo đề bài; không dựng, không đo) |
| [14] | CVE-2026-26007 — GitHub Advisory / pyca cryptography | https://github.com/advisories/GHSA-r6ph-v2qm-q3c2 | mục 2.1, 3.4, bảng đầu chương 6, 6.1, 6.2, 7.2, 10.1 |
| [15] | CVE-2026-33895 — CVE/GitHub Advisory (node-forge) | https://www.cve.org/CVERecord?id=CVE-2026-33895 | mục 2.5, 4.4, bảng đầu chương 6, 6.1, 6.2, 10.1 |
| [16] | Antipa, Brown, Menezes, Struik, Vanstone — PKC 2003 | — (đề bài không ghi URL) | không dùng |
| [17] | Brumley & Tuveri — ESORICS 2011 | — (đề bài không ghi URL) | không dùng |
| [18] | Minerva research line (CVE-2019-14318, CVE-2019-13628/13629) | — (đề bài không ghi URL) | bảng mốc công bố, mục 1.7, 4.0, 4.6, 8.1, 8.6, 10.5 |
| [19] | OpenSSL doc; libsecp256k1; libsodium; pyca/cryptography | — (đề bài không ghi URL) | OpenSSL: chương 1, 4, 6, 7, 8 và Kết luận · pyca/cryptography: chương 1, 3, 4, 6, 7, 8, 9, 10 · libsecp256k1, libsodium: không dùng |

Ngày truy xuất: bảy bản ghi CVE có trong corpus ([8]–[12], [14], [15]) được đối chiếu lại ngày **19/12/2026** bằng NVD API 2.0 (`https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=<CVE>`), riêng [10] đối chiếu thêm bằng OSV (`GHSA-77jf-fjjf-xcww`) và packument npm của `openpgp`; log đối chiếu ở `docs/report/verification/cve-reference-check-2026-12-19.txt` (kèm bảy phản hồi thô của NVD trong `docs/report/verification/nvd-2026-12-19/`). Phiên bản affected/fixed chính xác của từng hồ sơ nằm trong `data/public-corpus/D7/<CVE>.json` (`affected`, `fixed`) cùng URL nguồn trong `provenance.sources`; cơ chế `provenance.inference` (khai báo trong `packages/schemas/cve/cve-dossier.schema.json` và `lab/cve/dossier.py`) dành cho giá trị là suy luận của tác giả chứ không phải khẳng định của nguồn, và hiện **không** hồ sơ nào dùng nó — `fixed = 4.3.0` của CVE-2019-9155 là giá trị chính advisory OSV ghi còn `affected = <=4.2.0` là cận của NVD, nên cả hai đều là khẳng định của nguồn (test `test_inferred_values_are_declared_instead_of_read_as_sourced` ghim điều đó); nguồn [13] không có hồ sơ trong corpus nên không có phiên bản nào được dùng.

### 10.8 Đối chiếu ba tài liệu (†) và số liệu mốc công bố với bản gốc

Bản đề xuất (`docs/spec/Proposal_Master_Topic14_ECC_Format_v2.docx`) đánh dấu ba tài liệu tham khảo bằng (†) và ghi ở phần "Ghi chú về nguồn" rằng số liệu Minerva và TPM-FAIL lấy từ bản tóm tắt tìm kiếm, cần đối chiếu với bản gốc. Việc đối chiếu ấy đã làm ngày **20/12/2026**. Mọi trường trong bảng dưới đây được đọc từ phản hồi HTTP tải về máy trong ngày (DBLP API, bản ghi BibTeX và trang bản ghi của DBLP, tìm kiếm IACR ePrint, arXiv, PDF của USENIX và của TCHES); không trường nào được gõ từ trí nhớ, và phản hồi thô nằm ngoài repo. Log đầy đủ, kèm URL, mã HTTP, thời điểm UTC và trích dẫn nguyên văn: `docs/report/verification/dblp-iacr-reference-check-2026-12-20.txt`.

| Tài liệu (số thứ tự theo bản đề xuất) | Nguồn đối chiếu | Kết quả | Ghi chú |
|---|---|---|---|
| [1] Boneh–Venkatesan, *Hardness of Computing the Most Significant Bits of Secret Keys* (CRYPTO 1996) | DBLP (API, `.bib`); IACR ePrint | khớp | dòng trích thiếu LNCS 1109, trang 129–142 và DOI `10.1007/3-540-68697-5_11`; IACR ePrint không có bản nào của bài này |
| [2] Howgrave-Graham–Smart, *Lattice Attacks on Digital Signature Schemes* (2001) | DBLP (API, `.bib`, trang bản ghi); IACR ePrint | khớp | dòng trích thiếu tập 23, số 3, trang 283–290; DBLP ghi `DOI: —`; IACR ePrint không có bản nào của bài này |
| [9] TPM-FAIL (USENIX Security 2020) | DBLP (API, `.bib`); arXiv; PDF của USENIX | lệch (thiếu) | dòng trích không ghi tác giả và số trang; DBLP ghi bốn tác giả và trang 2057–2073; tên bài, hội nghị, năm và URL arXiv khớp |
| Số 500 / 1200 / 2100 của Minerva | ePrint 2020/728; TCHES 2020(4) | khớp | đúng thứ tự mô phỏng / thư viện / smartcard (trang 281, 295, 297) |
| Số ~40 000 của TPM-FAIL | arXiv 1911.05673; USENIX 2020 | khớp | bản gốc viết "40,000 signatures"; tóm tắt arXiv nói dưới 40 000 lần quan sát (câu nguyên văn nằm trong log); con số thuộc TPM phần cứng, còn Intel fTPM là khoảng 1 300 |
| Số ~900 khi Minerva chạy trên bộ dữ liệu TPM-FAIL | bài Minerva (TCHES 2020(4); ePrint 2020/728) | khớp nhưng lệch nguồn | không có trong bản arXiv của TPM-FAIL; bản gốc ghi ở 900 chữ ký tỷ lệ thành công còn thấp |

Hai điều thay đổi cách đọc bảng mốc công bố ở đầu chương 4. Thứ nhất, ba con số 500/1200/2100, 40 000 và 900 giờ đã khớp bản gốc nên không còn là số chưa kiểm chứng; chúng vẫn không phải mục tiêu phải đạt, vì đồ án đo trên bộ dữ liệu và công cụ của riêng mình. Thứ hai, con số 900 thuộc bài Minerva chứ không thuộc bản arXiv của TPM-FAIL, và ở mức 900 chữ ký bản gốc nói rõ tỷ lệ thành công còn thấp — nên bảng so sánh chỉ đối chiếu chiều hướng, không đối chiếu số tuyệt đối.

Giới hạn của lần đối chiếu này, ghi nguyên văn trong log: tệp PDF trên ePrint của bài Minerva không tải được (HTTP 403, trang thử thách) nên dùng PDF chính thức của TCHES; không có bản ePrint nào cho cả ba tài liệu (†) nên IACR không xác nhận được gì thêm; DOI và số trang in của [1] và [2] lấy từ DBLP chứ không từ trang của nhà xuất bản. Phần còn lại của bản đề xuất từng nằm ngoài phạm vi lần đầu; **log thứ hai** `docs/report/verification/putty-ladderleak-reference-check-2026-12-20.txt` (cùng ngày 20/12/2026, cùng cách làm: chỉ curl, không mở PDF) đã đối chiếu tiếp mốc **~60 chữ ký** của PuTTY (CVE-2024-31497) với advisory của nhà cung cấp và với bản ghi NVD (CWE-338, CVSS 5,9) và mệnh đề **"leaks less than 1 bit"** của LadderLeak với ePrint 2020/615 và bản ghi Crossref (DOI `10.1145/3372297.3417268`, trang 225–242, 2020-10-30) — cả hai đều khớp, và báo cáo không trích con số nào của LadderLeak nên không có câu nào phải sửa số. Sau hai log ấy, phần **vẫn chưa** được đối chiếu với bản gốc là: các hàng [2]–[7] của bảng 8.1 (Howgrave-Graham–Smart, Nguyen–Shparlinski, Breitner–Heninger, Albrecht–Heninger, Guessing Bits), các bài CTF [12]–[17] (writeup của bên thứ ba) và hai nguồn trong tài liệu [11] (CERT-EU 2024-039, LRQA); không mục nào trong số đó đóng góp một con số mà báo cáo đang trích dẫn.

### 10.9 Xuất báo cáo ra DOCX/PDF và đo số trang thật

`scripts/docs/export_report.py` xuất chính `docs/report/report.md` ra `.docx` và `.pdf` (ảnh nhúng, bảng rộng sang trang ngang) rồi **đo số trang thật của PDF** bằng một bộ đọc độc lập với bộ dựng (`pypdf`) và đối chiếu với bộ đếm nội bộ của `reportlab`; hai cách đếm phải khớp, lệch nhau thì số trang bị coi là không đáng tin. Cờ `--split-heading '## 10. Phụ lục: bằng chứng'` dựng thêm hai tệp con (thân bài và phụ lục) ở cùng định dạng để đo riêng từng phần; `--body-pt`, `--margin-cm` và `--wide-cols` đổi định dạng để đo lại. Bộ xuất này **không** phải phụ thuộc của lab: nó chạy bằng một venv tạm ngoài repo (`python-docx`, `reportlab`, `pypdf`), còn `report.md` vẫn là nguồn sự thật.

Bốn định dạng đã được đo: định dạng mặc định của bộ xuất, biến thể chỉ đưa bảng từ bảy cột trở lên sang trang ngang, biến thể thân bài 11 pt/lề 2 cm, và biến thể dày đặc (thân bài 9 pt, lề 1,5 cm, không bảng nào sang trang ngang). Lệnh nguyên văn và số trang của hai lần đo trước nằm trong `docs/report/verification/report-export-2026-12-20.txt`: lần đầu trên cây của đợt mười hai đo ba định dạng đầu và chỉ ghi số trang tổng; lần sau trên cây sinh ra `report.md` của đợt mười ba đo cả bốn định dạng và ghi thêm số trang riêng của thân bài và của phụ lục. Lần đo của đợt mười bốn, trên chính cây sinh ra `report.md` mà đợt này commit, nằm ở `docs/report/verification/report-export-w14-2026-12-20.txt`. Số trang không được chép vào đây vì nó đổi theo đúng cây đã dựng `report.md`; con số hiện hành và cách quy đổi theo mật độ trang nằm ở `docs/report/README.md`.

Những gì phép đo này **không** cho biết. Số trang của tệp `.docx` không đo được — python-docx không dàn trang và máy đo không có `soffice`/`libreoffice` — nên báo cáo không nêu con số nào cho DOCX. Hình thức trình bày (ngắt trang, khoảng trắng, vị trí hình) chưa được nhìn tận mắt vì máy đo không có trình xem PDF; chỉ kiểm được bằng văn bản trích xuất, số XObject ảnh và cmap của font. Số trang gắn với đúng định dạng đã ghi: đổi cỡ chữ, lề hay ngưỡng bảng rộng thì số trang đổi theo.

### 10.10 Đối chiếu solver Track E bằng công cụ ngoài BreakingECDSAwithLLL

Bản đề xuất nêu tên hai công cụ ngoài để đối chiếu solver Track E (bdd-predicate và BreakingECDSAwithLLL), nhưng `lab/track_e/crosscheck.py` trả `external_status="unavailable"` vì lab chạy offline và không vendor hai công cụ ấy. Đợt mười ba chạy thật **một** trong hai (công cụ còn lại chạy ở đợt mười lăm, mục 10.11): bản clone BreakingECDSAwithLLL ở commit `7cacc09e520e76621f3c6efa4b025118ae570039` (không chỉnh sửa gì), trong một image tạm **nằm ngoài repo** (Python 3.12.16, fpylll 0.6.4, olll 1.0.2), điều khiển bởi `scripts/tests/external_crosscheck.py`. Script sinh chữ ký bằng chính bộ ký của lab, dựng đúng instance HNP mà lab dựng, mã hoá sang định dạng CSV mà công cụ ngoài đọc, chạy công cụ ấy ở tiến trình con, rồi **xác minh độc lập** từng ứng viên bằng `d·G == Q` — không tin output của công cụ ngoài và không tin `d` của bộ ký. Công cụ ngoài in 2–11 ứng viên mỗi ca và không tự xác minh, nên ứng viên nào không thoả `d·G == Q` bị phân loại `wrong_key` chứ không tính là khôi phục. Phép mã hoá CSV là biến đổi dữ liệu do chính driver viết; driver tự kiểm lại nó ở mọi ca (`instance_ok` và `hidden_ok` đúng ở cả 40 ca) và `lab/tests/test_external_crosscheck.py` kiểm lại phép mã hoá ấy trên một đường cong nhỏ mà không cần mạng hay bản clone.

Lưới chính thức là 8 cấu hình × 5 seed = 40 lần chạy. Bảng dưới đếm từ `summary` của `result.json`, nguyên văn trong `docs/report/verification/external-crosscheck-2026-12-20.txt`.

| Cấu hình | Số ca | Công cụ ngoài khôi phục đúng | Ứng viên sai | Lab khôi phục | Khớp với lab |
|---|---|---|---|---|---|
| secp256k1 / msb_known / 248 bit / N=10 | 5 | 5 | 0 | 5 | 5 |
| secp256k1 / msb_known / 248 bit / N=2 | 5 | 0 | 5 | 5 | 0 |
| secp256k1 / lsb_known / 248 bit / N=10 | 5 | 5 | 0 | 5 | 5 |
| secp256k1 / lsb_known / 248 bit / N=2 | 5 | 0 | 5 | 5 | 0 |
| secp256k1 / msb_known / 128 bit / N=5 | 5 | 5 | 0 | 5 | 5 |
| secp256k1 / msb_known / 128 bit / N=3 | 5 | 3 | 2 | 5 | 3 |
| secp256k1 / msb_known / 128 bit / N=2 | 5 | 0 | 5 | 5 | 0 |
| toy32 / msb_known / 24 bit / N=8 | 5 | 5 | 0 | 5 | 5 |
| **Cộng** | **40** | **23** | **17** | **40** | **23** |

Trong lưới 40 ca không ca nào rơi vào `no_candidate`, `timeout` hay `tool_error`; 23 ca khôi phục đúng thì khoá khôi phục được cũng trùng đúng khoá thật của bộ ký. Số chiều lattice của công cụ ngoài là N+1 (của lab là N+2) và phép rút gọn của nó là LLL thuần Python (`olll`), nên hai cấu hình N=10 tốn 158–183 giây mỗi ca, còn ba cấu hình N=2 tốn 0,12–0,15 giây mỗi ca (trung bình theo cấu hình 0,14 · 0,14 · 0,13 giây).

Ở các cấu hình đủ thông tin (248 bit đã biết với N=10 cho cả `msb_known` lẫn `lsb_known`, 128 bit với N=5, và toy32 với N=8) công cụ ngoài khôi phục đúng 20/20 và khớp với solver nội bộ 20/20. Ở cấu hình biên (128 bit, N=3) nó đúng 3/5 — có ca thất bại thật và được giữ nguyên trong bảng. Ở các cấu hình thiếu chữ ký (N=2, 15 ca) nó trả về ứng viên sai cả 15 ca, trong khi solver nội bộ khôi phục đúng 40/40 ca của lưới. Nguyên nhân không phải lỗi của bên nào: công cụ ngoài dựng lattice theo **hiệu** nonce so với chữ ký cuối nên chỉ có N−1 phương trình, còn `lab/track_e/lattice.py` dùng cả N chữ ký trong nhúng Kannan. Hai solver vì thế không tương đương, và bất đồng ở các ca thiếu chữ ký **không** phải bằng chứng rằng solver nội bộ sai.

Hai cấu hình E05 của chính sweep Track E (`known_bits=8`, tức 248 bit ẩn, với N=40 và N=24) cũng được thử riêng: công cụ ngoài **không** xong trong 600 giây ở cả hai ca (`timeout`, không in ứng viên nào), vì lattice của nó có 41 và 25 chiều và phép rút gọn là LLL thuần Python (`olll` 1.0.2). Ở ca N=40 solver nội bộ khôi phục đúng khoá trong 0,18 giây; ở ca N=24 solver nội bộ cũng **không** khôi phục được (`candidate=null`) — đúng với chính lưới E05 của lab, nơi 24 chữ ký chỉ rò 192 bit (< 256) nên thất bại còn 40 chữ ký rò 320 bit nên thành công. Ở ca N=24 vì thế cả hai bên cùng không ra khoá, nên không có bất đồng nào để diễn giải. Thời gian hoàn tất thật của công cụ ngoài ở hai ca ấy không đo được.

Giới hạn của lần đối chiếu này. Công cụ ngoài không được vendor vào lab, nên `lab/track_e/crosscheck.py` vẫn trả `external_status="unavailable"` và CI không chạy phép đối chiếu này (nó cần mạng để clone công cụ, `fpylll` và một image khác với `ecclab/lab`); trên host không có `fpylll` hoặc không có bản clone, chính driver in `external_status="unavailable"` rồi thoát 0 chứ không giả vờ chạy. bdd-predicate — công cụ thứ hai mà bản đề xuất nêu tên — không được thử trong lần chạy này; nó chạy ở đợt mười lăm và được ghi ở mục 10.11. Dữ liệu là chữ ký synthetic trên curve của lab, không phải binary thật, và không phải bằng chứng về bất kỳ CVE nào. Hai cấu hình E05 nói trên không cho số liệu đối chiếu nào (công cụ ngoài hết giờ), và lưới chưa thử P-256/P-521 cũng như tuỳ chọn `--bkz` của công cụ ngoài. Lưới 40 ca chạy bằng bản driver trước khi sửa nhánh hết giờ; lỗi ấy chỉ nằm ở nhánh hết giờ và ở bước ghi JSON nên không ảnh hưởng tới số liệu của 40 ca đó, và nhánh hết giờ sau khi sửa đã được thử riêng. Thời gian đo trên máy dùng chung nên có nhiễu: số giây chỉ nên dùng để so sánh tương đối.

### 10.11 Đối chiếu solver Track E bằng công cụ ngoài bdd-predicate

Bản đề xuất nêu hai công cụ ngoài để đối chiếu solver Track E; mục 10.10 đã chạy thật BreakingECDSAwithLLL, còn
bdd-predicate (Albrecht – Heninger, `https://github.com/malb/bdd-predicate`) chưa được thử cho tới đợt này. Mục này
ghi lần chạy thật công cụ còn lại: bản clone ở commit `9ff858b65ca42dffd46cca9c549e1cdcc97e616f`, không sửa tệp nào
(`git status --porcelain` rỗng), nằm ngoài repo, trong env Sage 10.10 / fpylll 0.6.4 / ecdsa 0.19.2 / click 8.5.1.

G6K không dựng được trên host aarch64 này, nên chỉ hai solver fpylll-only chạy được: `enum_pred` và `bkz-enum`. Bằng
chứng đã commit là `docs/report/verification/g6k-build-2026-12-21.txt`: lần dựng G6K duy nhất đã chạy dừng ở
`aclocal-1.16: command not found` (host không có autotools), tức là trước bước biên dịch, và một thăm dò cùng ngày
cho thấy `g++` 13.3.0 của host không biên dịch được một tệp kéo `<immintrin.h>` — header mà
`g6k-0.1.2/kernel/simd.h` dòng 7 kéo vào không điều kiện. `scripts/tests/bdd_predicate_runner.py` đặt một mô-đun
`g6k` giả vào `sys.modules` trước khi nạp `ecdsa_cli.py`; mọi lớp sàng mà nó định nghĩa đều từ chối ngay ở
`__init__` bằng `RuntimeError`, nên không có đường nào chạy im lặng, và driver từ chối mọi `--solver` ngoài hai
solver ấy trước khi chạy lưới.

`scripts/tests/external_crosscheck_bdd.py` sinh chữ ký bằng chính `lab.track_e.hnp.biased_signatures`, ghi đúng định
dạng `klen h sig key` mà `ECDSASolver` đọc (nó tự `verify_digest` từng dòng), chạy công cụ ngoài ở tiến trình con
rồi **xác minh độc lập** từng ứng viên bằng `d·G == Q` — không tin output của công cụ và không tin `d` của bộ ký.
Mỗi ca tự kiểm instance trước khi chạy (`instance_ok` và `hidden_ok` đúng ở cả 40 ca).

Lưới là 8 cấu hình × 5 seed = 40 ca cho mỗi solver, mô hình rò rỉ `msb_zero`, giới hạn 300 giây mỗi ca. Hai bảng
dưới đếm từ `summary` của hai artifact, nguyên văn trong
`docs/report/verification/external-crosscheck-bdd-2026-12-21.txt`.

Cột `Ngoài đúng` là số ca công cụ ngoài khôi phục đúng khoá và được xác minh bằng `d·G == Q`; `Lab đúng` là số ca
solver của lab khôi phục đúng; `Cùng đúng` là số ca cả hai cùng khôi phục đúng.

**Lưới `bkz-enum`.**

| Cấu hình | Ca | Ngoài đúng | Không ứng viên | Sai khoá | Hết giờ | Lỗi công cụ | Lab đúng | Cùng đúng |
|---|---|---|---|---|---|---|---|---|
| secp256k1 / msb_zero / 8 / N=48 | 5 | 5 | 0 | 0 | 0 | 0 | 5 | 5 |
| secp256k1 / msb_zero / 8 / N=40 | 5 | 5 | 0 | 0 | 0 | 0 | 5 | 5 |
| secp256k1 / msb_zero / 8 / N=32 | 5 | 1 | 4 | 0 | 0 | 0 | 0 | 0 |
| P-256 / msb_zero / 8 / N=48 | 5 | 5 | 0 | 0 | 0 | 0 | 5 | 5 |
| P-256 / msb_zero / 8 / N=40 | 5 | 5 | 0 | 0 | 0 | 0 | 5 | 5 |
| P-521 / msb_zero / 9 / N=80 | 5 | 5 | 0 | 0 | 0 | 0 | 5 | 5 |
| P-521 / msb_zero / 9 / N=64 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| secp256k1 / msb_zero / 4 / N=20 | 5 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| **Cộng** | **40** | **31** | **9** | **0** | **0** | **0** | **25** | **25** |

**Lưới `enum_pred`.**

| Cấu hình | Ca | Ngoài đúng | Không ứng viên | Sai khoá | Hết giờ | Lỗi công cụ | Lab đúng | Cùng đúng |
|---|---|---|---|---|---|---|---|---|
| secp256k1 / msb_zero / 8 / N=48 | 5 | 5 | 0 | 0 | 0 | 0 | 5 | 5 |
| secp256k1 / msb_zero / 8 / N=40 | 5 | 5 | 0 | 0 | 0 | 0 | 5 | 5 |
| secp256k1 / msb_zero / 8 / N=32 | 5 | 1 | 0 | 0 | 0 | 4 | 0 | 0 |
| P-256 / msb_zero / 8 / N=48 | 5 | 5 | 0 | 0 | 0 | 0 | 5 | 5 |
| P-256 / msb_zero / 8 / N=40 | 5 | 5 | 0 | 0 | 0 | 0 | 5 | 5 |
| P-521 / msb_zero / 9 / N=80 | 5 | 0 | 0 | 0 | 5 | 0 | 5 | 0 |
| P-521 / msb_zero / 9 / N=64 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| secp256k1 / msb_zero / 4 / N=20 | 5 | 0 | 0 | 0 | 5 | 0 | 0 | 0 |
| **Cộng** | **40** | **26** | **0** | **0** | **10** | **4** | **25** | **20** |

Đọc hai bảng. Ở lưới `bkz-enum` công cụ ngoài khôi phục đúng và được xác minh ở 31/40 ca, không ca nào sai khoá, hết
giờ hay lỗi; solver của lab khôi phục đúng ở 25/40 ca. Hai bên cùng đúng 25 ca, cùng thua 9 ca, chỉ công cụ ngoài
đúng 6 ca và chỉ lab đúng 0 ca. Con số trùng khớp 34/40 là sự **trùng khớp** (kể cả khi cả hai cùng thất bại), không
phải số lần lab được xác nhận — số đó là 25. Sáu ca chỉ công cụ ngoài đúng là 5 ca của cấu hình P-521 / 9 bit / N=64
và 1 ca của secp256k1 / 8 bit / N=32; chín ca cùng thua là 5 ca của cấu hình secp256k1 / 4 bit / N=20 (ca thất bại
có chủ đích, đúng với hàng `deliberate failure` của bảng profile lattice trong `docs/experiments/track-e.md`) và 4
ca còn lại của secp256k1 / 8 bit / N=32.

Ở cấu hình P-521 / 9 bit / N=64, solver của lab không khôi phục được ca nào (0/5) trong khi công cụ ngoài khôi phục
đúng cả 5 ca. Đây là bất đồng thật và được giữ nguyên trong bảng; nó **không** phải bằng chứng rằng solver nội bộ
sai, vì chính sweep E08 của lab (P-521, 9 bit, 10 seed mỗi mức N) cũng ghi 0/10 ở N=64 và 10/10 ở N=80, và vì hai
bên dựng hai lattice khác nhau: công cụ ngoài dùng `d = m + 1` chiều với đủ `m` chữ ký (mặc định trong
`ECDSASolver.__init__`), còn lab dùng nhúng Kannan `N + 2` chiều (`rows[].lab.lattice_dim` trong artifact).

Ở lưới `enum_pred` công cụ ngoài khôi phục đúng ở 26/40 ca, hết giờ 10 ca và lỗi 4 ca; solver của lab vẫn khôi phục
đúng 25/40 ca. Hai bên cùng đúng 20 ca, cùng thua 9 ca, chỉ công cụ ngoài đúng 6 ca và chỉ lab đúng 5 ca — 5 ca ấy
là cấu hình P-521 / 9 bit / N=80, nơi `enum_pred` hết giờ cả 5 ca còn `bkz-enum` và lab đều khôi phục đúng cả 5 ca.
Bốn ca `tool_error` là ca tiến trình con kết thúc bằng `SystemError: calling remove_from_pari_stack() inside
sig_on()` — đuôi stderr đã che ghi đúng thông báo ấy, tức là lỗi của môi trường Sage/pari trong tiến trình con —
không phải một khoá sai, và không ca nào trong hai lưới rơi vào `wrong_key`.

Giới hạn của lần đối chiếu này. Chỉ mô hình `msb_zero` biểu diễn được: `ECDSASolver` tự kiểm từng chữ ký bằng
`verify_digest`, `r = (kG).x` gắn `r` với nonce thật, và lattice của nó giả định nonce nằm trọn trong `[0,
2^klen_i)` cho từng chữ ký, đặt tâm ở `2^(klen_i-1)` và không có tham số dịch — nên `msb_known` với giá trị khác 0,
`lsb_known`, `window` và `linear` không biểu diễn được bằng định dạng này. Đây là đối chiếu ở **mức solver** trên
cùng một instance, không phải mức lattice, nên lattice của lab không được xác nhận bởi lần chạy này; và không cột
nào của bảng Track E (thời gian, số chiều, `δ`) được đo lại ở đây. Bốn mươi ca chỉ mang 10 khoá thật khác nhau — 5 khoá dùng chung cho P-256 và secp256k1, 5 khoá cho P-521 — vì
`biased_signatures` lấy `d = rng.randrange(1, n)` làm lần rút đầu của `random.Random(seed)`, mà `randrange` rút
`getrandbits((n-1).bit_length())` và chỉ rút lại khi ứng viên lớn hơn hoặc bằng `n-1`: secp256k1 và P-256 có cùng độ
dài bit của `n-1` nên nhận cùng một `d` cho mỗi seed, còn P-521 nhận `d` khác. Tỉ lệ theo cấu hình vì thế không độc
lập. Lần
chạy nằm ngoài lab: `lab/track_e/crosscheck.py` vẫn trả `external_status="unavailable"`, và đó vẫn là mô tả đúng cho
lab chạy offline. Dữ liệu là chữ ký synthetic trên curve của lab, không phải binary thật, và không phải bằng chứng
về bất kỳ CVE nào.

Kỷ luật khoá riêng. Bản chạy đầu tiên của đợt này ghi khoá riêng thô vào artifact (đuôi stdout của công cụ ngoài,
nơi `ecdsa_cli.py` in `Success. Secret key: 0x…`, và ứng viên của lab). Lỗi ấy được sửa trước khi chạy lại: driver
giờ che cả nhãn `Secret key:` lẫn mọi chuỗi `0x` + từ 32 ký tự hex trở lên, artifact cũ bị xoá, và **mọi** con số
trong mục này và trong tệp log lấy từ bản chạy sau khi sửa. `lab/tests/test_external_crosscheck_bdd.py` kiểm điều đó
bằng hành vi — nó dựng một ca với công cụ giả in khoá rồi quét cả hàng JSON — chứ không grep mã nguồn; bản test
grep-nguồn trước đó vẫn xanh trong khi artifact rò rỉ khoá.

Hai artifact JSON đã che khoá nằm ở `docs/report/verification/external-crosscheck-bdd-2026-12-21/` (bản chép nguyên
byte của đầu ra driver, kèm `README.md` ghi sha256 của chính hai tệp ấy và của driver lẫn runner). Tệp vào mà công
cụ ngoài đọc không commit: chúng tái sinh được từ cặp (cấu hình, seed) bằng chính driver.

Giới hạn đã biết của driver, ghi lại chứ không sửa để giữ truy nguồn. `redact()` chỉ che nhãn `Secret key:` và chuỗi
`0x` + từ 32 ký tự hex trở lên; nó không che số thập phân dài hay hex không tiền tố. Định dạng `ecdsa_cli.py` in ra
là `0x…` nên không có rò rỉ thật, và quét chính hai artifact đã commit cho 0 chuỗi `0x` + từ 32 ký tự hex trở
lên cùng 0 số thập phân từ 30 chữ số trở lên. Hai artifact vẫn chứa 99 và 94 chuỗi hex **không tiền tố** dài từ 32 ký
tự, trong đó 98 và 93 chuỗi dài đúng 64 ký tự: đó là vân tay `sha256` của khoá, của ứng viên và của mã nguồn
(`lab/common/hashing.py::key_fingerprint` băm chuỗi thập phân của khoá), không phải khoá. Câu đếm vì thế phải nói
rõ loại nào bằng 0, vì `redact()` không che loại không tiền tố. `--timeout` không nằm trong artifact: con số 300 giây là tham số dòng lệnh, dấu vết còn lại là
`external.seconds` của các ca hết giờ, từ 300.025 đến 300.129 giây. `summarise()` đếm ca `invalid_instance` vào
`both_failed` dù ca ấy không có giá trị so sánh, nhưng hai lưới này có 0 ca như thế. Một `--config` sai in traceback
thay vì thoát mã 2. Đường `usvp.py:768` gọi `Siever.MatGSO(A)` ở mức lớp nên ném `AttributeError` chứ không phải
`RuntimeError`; nó vẫn hỏng to tiếng và không nằm trong hai lưới đã đo. Hai artifact còn ghi đường dẫn tuyệt đối của máy chạy — mỗi tệp 44 đường dẫn khác nhau, 203 lần xuất hiện — gồm
`workdir`, thư mục bản clone, trình thông dịch của env, tệp vào của từng ca và đường dẫn của chính repo này
(`external_tool.runner`), kèm `host.platform` của máy đo. Đó không phải bí mật (các tệp log đã commit của các đợt
trước cũng ghi đường dẫn `/home/ubuntu/…`) và không guard nào quét `docs/report/verification/`
(`lab/tests/test_manifest.py` chỉ quét `evidence/`, mẫu `HOST_PATH` của nó không có `/tmp`), nhưng chúng không tái
sinh được trên máy khác; chúng không được che lại vì artifact phải trùng từng byte với tệp driver đã ghi. Sửa những điểm ấy đòi sửa driver hoặc runner, mà artifact ghi sha256 của chính bản mã
đã chạy, nên chúng nằm trong tệp log chứ không được vá sau lần chạy.

### 1.1 Bối cảnh

Mật mã đường cong elliptic (ECC) hiện diện ở gần như mọi tầng của một ứng dụng blockchain thực tế: chữ ký ECDSA trên secp256k1 dùng cho ví và giao dịch, ECDH dùng để mã hoá kênh gửi đơn hàng, và Ed25519 xuất hiện trong một số thành phần xác thực. Ở mức toán học, độ an toàn của các sơ đồ này dựa trên bài toán logarit rời rạc trên nhóm điểm của đường cong, một bài toán mà các thuật toán tổng quát đã biết đều cần khoảng `O(√n)` phép toán nhóm với `n` là bậc của nhóm. Với các đường cong chuẩn như P-256, secp256k1 hay P-521, con số đó nằm ngoài khả năng tính toán thực tế.

Điểm yếu thực sự của ECC trong các hệ thống đang chạy hầu như không nằm ở toán học, mà nằm ở **cách cài đặt**. Một thư viện bỏ sót một bước kiểm tra điểm đầu vào, một bộ sinh nonce ký để lộ vài bit cao của số ngẫu nhiên, một nhánh điều kiện phụ thuộc vào bit bí mật, hay một bộ xác minh chấp nhận biểu diễn không chuẩn của chữ ký, đều có thể biến một bài toán logarit rời rạc có độ khó `2^128` thành một bài toán giải được trong vài phút. Lịch sử các lỗ hổng công khai trong Bouncy Castle, go-jose, PuTTY, OpenSSL, pyca/cryptography và node-forge minh hoạ đúng điều đó: cùng một đường cong chuẩn, nhưng hành vi của phần mềm quyết định kết quả.

Đề tài của báo cáo này — *ECC Cryptanalysis & Implementation Failure Engineering* (Topic 14) — được đặt ra trong bối cảnh đó. Thay vì hỏi "đường cong này có an toàn không", đề tài hỏi một câu khó hơn và sát thực tế hơn: **khi một cài đặt cụ thể có lỗi, năng lực tấn công thực sự đạt tới đâu, bằng chứng nào chứng minh điều đó, và sau khi vá thì cùng cuộc tấn công đó còn hiệu lực không**.

### 1.2 Hai khối sản phẩm

Đồ án gồm hai khối gắn chặt với nhau, cùng dùng chung một kho mã nguồn và một bộ quy ước về bằng chứng.

Khối thứ nhất là **một sàn swap EVM cục bộ** hoạt động trên chuỗi anvil (chainId 31337): người dùng ký một lệnh swap theo chuẩn EIP-712 trong ví, ứng dụng web mã hoá lệnh đó thành một envelope JWE (ECDH-ES + A256GCM trên P-256) rồi gửi cho backend; backend giải mã, kiểm tra chữ ký, tạo đơn hàng và giao việc cho relayer; relayer ký và gửi giao dịch `executeSwap` lên hợp đồng Router; Router tự xác minh lại mọi điều kiện ảnh hưởng tới token trước khi thực thi. Mục đích của khối này không phải là xây dựng một sàn giao dịch hoàn chỉnh, mà là tạo ra một **hệ thống thật** có đủ các bề mặt mật mã (ký, mã hoá, xác minh, quản lý khoá, triển khai container) để các lỗi cài đặt có chỗ để tồn tại và để lộ tác động.

Khối thứ hai là **phòng thí nghiệm nghiên cứu** gồm bốn track tấn công D (invalid-curve / small-subgroup trên receiver ECDH), E (rò rỉ nonce ECDSA và bài toán Hidden Number Problem), F (kênh phụ thời gian) và G (chính sách xác minh chữ ký và phát lại), ba baseline toán học A/B/C, một bộ adapter tái lập lỗ hổng lịch sử, và một corpus công khai `{{CORPUS_RANGE}}` có nhãn rõ ràng. Phòng thí nghiệm này không chạy trên hệ thống của ai: toàn bộ target là do repo tự dựng, khoá là khoá lab, token là token không có giá trị.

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

Về phía lỗ hổng lịch sử, đồ án tái lập {{N_CVE}} hồ sơ CVE trong phạm vi một phòng thí nghiệm môn học: dựng bản dựng thật ở nơi khả thi, dựng mô phỏng ở mức lớp lỗi ở nơi không khả thi, và ghi rõ phần nào **không** phải binary gốc. Đồ án không phát hành exploit cho sản phẩm thật.

### 1.5 Phương pháp làm việc

Phương pháp của đồ án là **thực nghiệm có kiểm soát**, không phải mô phỏng lý thuyết. Mỗi track được tổ chức theo cùng một dây chuyền: target (thành phần có lỗi và bản vá) → generator sinh corpus → solver (mã tấn công) → evaluator độc lập → manifest ghi lại bằng chứng. Ground truth (khóa, nonce, seed sinh khóa) nằm trong thư mục riêng chỉ evaluator đọc; solver chỉ nhận input công khai.

Thống kê được dùng một cách có kỷ luật: lưới tham số được chốt **trước** khi chạy; mọi trial, kể cả thất bại và cấu hình quá ít dữ liệu, đều được giữ lại; tỉ lệ thành công đi kèm khoảng tin cậy Wilson 95%; quyết định phát hiện rò rỉ dựa trên cỡ hiệu ứng và khoảng tin cậy trước, p-value sau; và một kết quả null luôn được báo cáo kèm giới hạn cảm biến của phép đo.

Cuối cùng, toàn bộ báo cáo này được **sinh lại từ artifact** bằng `python -m lab.reporting.thesis`: các bảng số (trạng thái CVE, registry corpus, so sánh bản lỗi và bản vá, tổng hợp run, mốc công bố) đến từ dữ liệu trên đĩa, còn phần văn xuôi diễn giải do tác giả hoàn thiện. Cách làm này bảo đảm rằng khi dữ liệu thay đổi, bảng số thay đổi theo, và người đọc có thể kiểm tra lại từng con số.

Bản đồ tổng quát của mô hình cũng được sinh theo đúng cách đó: `python -m lab.reporting.model_overview` dựng hình từ `ontology/system.yaml`, `lab/work_factor.py`, các file `deploy/profiles/*.yaml` và `evidence/run-index.json`, nên không ô nào trên hình được gõ tay. Tài liệu giải thích hình nằm ở `docs/report/model-overview.md`, còn bản in nằm ở mục 8.0 của báo cáo.

### 1.6 Cấu trúc báo cáo

Báo cáo gồm mười chương. Chương 2 trình bày cơ sở toán học cần thiết, từ nhóm điểm trên đường cong, bài toán logarit rời rạc, ECDH và ECDSA, tới bài toán Hidden Number Problem, mô hình work factor hiệu dụng và các công cụ thống kê được dùng xuyên suốt. Chương 3 mô tả mô hình đe doạ: năm vùng tin cậy, sáu profile và bảy control, cùng phân loại các thất bại triển khai.

Chương 4 là chương dài nhất, trình bày chi tiết bốn track tấn công D/E/F/G: mô hình oracle, cấu hình thí nghiệm, số liệu đo được, bản vá, và những gì chưa làm được. Chương 5 trình bày ba baseline toán học A/B/C đóng vai trò kiểm chứng đường ống và đối chứng. Chương 6 bàn về {{N_CVE}} hồ sơ CVE lịch sử với trạng thái thực và so sánh trước/sau vá.

Chương 7 mô tả corpus `{{CORPUS_RANGE}}`, cách ly ground truth, sao lưu/khôi phục và tái lập. Chương 8 bàn về thống kê và cách đọc các con số, kể cả việc đối chiếu với các mốc đã công bố. Chương 9 kết luận với đóng góp, giới hạn và hướng mở rộng. Chương 10 là phụ lục bằng chứng.

### 1.7 Quy ước trình bày và giới hạn của báo cáo

Ba quy ước được áp dụng xuyên suốt. Thứ nhất, mọi con số xuất hiện trong văn xuôi đều phải đọc được từ một artifact đã commit hoặc một tài liệu đã commit; khi một con số chưa tồn tại, báo cáo ghi một marker `<!-- PENDING:... -->` tại đúng chỗ đó thay vì điền một giá trị ước lượng, và danh sách các marker được liệt kê ở phụ lục. Thứ hai, báo cáo phân biệt rõ **số đo** (đo được từ artifact), **số mô hình** (ước lượng từ tham số đại diện, ví dụ bảng work factor) và **số trích dẫn từ đề bài** (ví dụ các mốc công bố của PuTTY, Minerva, TPM-FAIL). Thứ ba, các phát biểu về tác động luôn kèm phạm vi: "làm lộ bí mật của envelope" không đồng nghĩa với "lấy được khóa ví".

Báo cáo này có ba giới hạn cần nói ngay từ đầu. Thứ nhất, toàn bộ phép đo thời gian được thực hiện trên host Linux aarch64 với bộ đếm thô (40 ns mỗi tick), không phải trên host Linux x86_64 có ghim nhân và tắt turbo như đề bài yêu cầu cho phép đo CVE ở mức ~300 ns. Thứ hai, bằng chứng chạy thật có hai bản: thư mục `runs/` nguyên bản vẫn bị `.gitignore` và chỉ tồn tại trên host đo, còn repo chứa `evidence/` — bản đã biên tập của `runs/` (manifest và artifact công khai, đường dẫn tương đối, **không** có ground truth) — cùng corpus công khai `{{CORPUS_RANGE}}`. Vì vậy mọi con số trong báo cáo đọc được từ `evidence/`, từ corpus hoặc từ tài liệu đã commit, chứ không cần tới `runs/`: bảng run ở chương 4 và chương 8 đọc `evidence/run-index.json`, tức phép chiếu đã commit của `runs/**/manifest.json`, nên `report.md` tái sinh được từ một bản clone sạch. Thứ ba, các thí nghiệm trên đường cong toy minh hoạ **cơ chế**, không ngoại suy thành mức an toàn của đường cong chuẩn; báo cáo không tuyên bố P-256 hay bất kỳ đường cong chuẩn nào bị phá, và không tuyên bố khóa sản phẩm nào bị lộ.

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

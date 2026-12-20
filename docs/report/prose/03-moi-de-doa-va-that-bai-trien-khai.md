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

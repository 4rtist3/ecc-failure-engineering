### 10.1 Chỉ mục bằng chứng trong `evidence/`

`evidence/` là bản biên tập của `runs/` (mục 7.7). Bảng dưới đây **không được gõ tay**: `lab/reporting/thesis.py` sinh nó trực tiếp từ `evidence/index.json` khi chạy `python -m lab.reporting.thesis`, nên nó không thể lệch khỏi index. {{EVIDENCE_SUMMARY}} Người đọc có thể kiểm lại bằng `sha256sum` trên từng tệp; `evidence/index.json` ghi cả `source_sha256` (băm tệp nguồn: trong `runs/` với 39 mục, chính tệp stdout thô trong `evidence/cve/` với bảy mục `cve-raw-log`, quy tắc 8) lẫn `sha256` (bản đã biên tập; trùng `source_sha256` ở bảy mục ấy).

{{EVIDENCE_TABLE}}

Hai điều cần nói thêm về bảng này. Thứ nhất, cột "run / hồ sơ / kết quả" chỉ có ở các mục `run-manifest`; các mục còn lại (`artifact`, `sweep`, `lattice-profile`, `track-f-evidence`, `cve-raw-log`) là nội dung mà manifest trỏ tới, hoặc — với bốn loại cuối — artifact không có manifest: `sweep`, `lattice-profile` và `track-f-evidence` là artifact độc lập được chọn theo danh sách cho phép (quy tắc 6 ở mục 7.7), còn `cve-raw-log` là stdout thô của chính bản dựng thật mà script chỉ lập chỉ mục (quy tắc 8). Thứ hai, mười hai manifest gồm bốn vòng lặp `cycle` và hai run phía của mỗi track D/E/F/G — đúng như quy tắc chọn lọc trong `extract_evidence.py`; các tệp còn lại đến từ sweep `N` và sweep `Q` của Track D, lưới E05 của Track E, hồ sơ lattice, run bằng chứng Track F mới nhất, và bảy tệp stdout thô trong `evidence/cve/`. Thứ ba, `run_id` của mười hai manifest đó là id **tổng hợp** của thư mục artifact (hậu tố suy từ `sha256` của `comparison.json` nguồn, hoặc từ đường dẫn thư mục run khi không có `comparison.json`), không phải `run_id` của run oracle đã sinh ra artifact: `comparison.json` mới ghi `run_id`/`run_dir` của run oracle (ví dụ `D-20261219T033128Z-d074dd`), còn ánh xạ từ id tổng hợp sang thư mục nguồn nằm ở `_rel_dir` trong `evidence/run-index.json`.

### 10.2 Danh sách marker `PENDING`

Báo cáo dùng marker `<!-- PENDING:<khóa> -->` tại đúng chỗ một con số chưa tồn tại trong repo. Bảng dưới đây được **sinh tự động** từ chính văn xuôi khi chạy `python -m lab.reporting.thesis`, nên nó luôn khớp với nội dung báo cáo: khi một marker được thay bằng số thật, nó tự biến mất khỏi bảng này.

{{PENDING_TABLE}}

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

Hai tệp đó hiện có {{GUARD_TESTS}}; con số này do generator đếm từ chính hai tệp test trên đĩa (`def test_`) chứ không gõ tay, nên nó không thể lệch khỏi tệp test. Kết quả của lần chạy trên cây đã commit sinh ra chính tệp này — container `ecclab/lab`, sau khi `report.md` đã được sinh lại và commit — được ghi ở mục 9 của `docs/report/verification/final-tree-guard-2026-12-19.txt` (do commit đóng đợt thêm vào sau commit sinh ra tệp này), kèm hash của cây mà nó đo; mục 8 là lần chạy trước đó trên `d8a0cfc`. Cả hai mục đều ghi lần chạy lại của bộ fast trên cùng cây, và bộ canh báo cáo không bỏ qua test nào.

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
| [10] | CVE-2019-9155 — NVD (OpenPGP.js) | https://nvd.nist.gov/vuln/detail/CVE-2019-9155 | bảng đầu chương 6, mục 6.1, 6.5, 6.7, 7.8, 10.2 |
| [11] | CVE-2024-31497 — NVD/CERT-EU (PuTTY) | https://nvd.nist.gov/vuln/detail/CVE-2024-31497 | bảng mốc công bố, mục 4.2, 4.6, bảng đầu chương 6, 6.1, 6.3, 7.2, 7.8 |
| [12] | CVE-2024-13176 — OpenSSL Security Advisory (2025) | https://www.openssl.org/news/vulnerabilities/ | mục 4.3, bảng đầu chương 6, 6.1, 6.4, 6.7, 7.2, 8.7 |
| [13] | CVE-2024-1544 — NVD (wolfSSL) | https://nvd.nist.gov/vuln/detail/CVE-2024-1544 | mục 4.2 (nhắc theo đề bài; không dựng, không đo) |
| [14] | CVE-2026-26007 — GitHub Advisory / pyca cryptography | https://github.com/advisories/GHSA-r6ph-v2qm-q3c2 | mục 2.1, 3.4, bảng đầu chương 6, 6.1, 6.3, 7.2, 7.8, 10.1, 10.2 |
| [15] | CVE-2026-33895 — CVE/GitHub Advisory (node-forge) | https://www.cve.org/CVERecord?id=CVE-2026-33895 | mục 2.5, 4.4, bảng đầu chương 6, 6.1, 6.2, 10.1 |
| [16] | Antipa, Brown, Menezes, Struik, Vanstone — PKC 2003 | — (đề bài không ghi URL) | không dùng |
| [17] | Brumley & Tuveri — ESORICS 2011 | — (đề bài không ghi URL) | không dùng |
| [18] | Minerva research line (CVE-2019-14318, CVE-2019-13628/13629) | — (đề bài không ghi URL) | bảng mốc công bố, mục 1.7, 4.0, 4.6, 8.1, 8.6, 10.5 |
| [19] | OpenSSL doc; libsecp256k1; libsodium; pyca/cryptography | — (đề bài không ghi URL) | OpenSSL: chương 1, 4, 6, 7, 8 và Kết luận · pyca/cryptography: chương 1, 3, 4, 6, 7, 8, 9, 10 · libsecp256k1, libsodium: không dùng |

Ngày truy xuất: bảy bản ghi CVE có trong corpus ([8]–[12], [14], [15]) được đối chiếu lại ngày **19/12/2026** bằng NVD API 2.0 (`https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=<CVE>`), riêng [10] đối chiếu thêm bằng OSV (`GHSA-77jf-fjjf-xcww`) và packument npm của `openpgp`; log đối chiếu ở `docs/report/verification/cve-reference-check-2026-12-19.txt` (kèm bảy phản hồi thô của NVD trong `docs/report/verification/nvd-2026-12-19/`). Phiên bản affected/fixed chính xác của từng hồ sơ nằm trong `data/public-corpus/D7/<CVE>.json` (`affected`, `fixed`) cùng URL nguồn trong `provenance.sources`, và giá trị nào là suy luận của tác giả chứ không phải khẳng định của nguồn thì hồ sơ ghi rõ trong `provenance.inference` (hiện chỉ có `fixed` của CVE-2019-9155); nguồn [13] không có hồ sơ trong corpus nên không có phiên bản nào được dùng.

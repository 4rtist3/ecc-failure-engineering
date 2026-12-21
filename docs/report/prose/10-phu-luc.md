### 10.1 Chỉ mục bằng chứng trong `evidence/`

`evidence/` là bản biên tập của `runs/` (mục 7.7). Bảng dưới đây **không được gõ tay**: `lab/reporting/thesis.py` sinh nó trực tiếp từ `evidence/index.json` khi chạy `python -m lab.reporting.thesis`, nên nó không thể lệch khỏi index. {{EVIDENCE_SUMMARY}} Người đọc có thể kiểm lại bằng `sha256sum` trên từng tệp; `evidence/index.json` ghi cả `source_sha256` (băm tệp nguồn: tệp trong `runs/` với mọi mục không phải `cve-raw-log`, chính tệp stdout thô trong `evidence/cve/` với các mục `cve-raw-log`, quy tắc 8) lẫn `sha256` (bản đã biên tập; trùng `source_sha256` ở các mục `cve-raw-log`, vì tệp ấy tự là nguồn của chính nó nên không có gì để biên tập).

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

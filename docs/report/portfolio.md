# Portfolio reproducibility report (L06)

Tổng hợp **chỉ từ artifact thật** (`evidence/run-index.json`, `data/public-corpus/`). Hiện không có run failed/timed_out nào trong 90 run đã commit. Không chứa private key — chỉ trạng thái/fingerprint.

## Runs theo track

| track | tổng run | theo status |
| --- | --- | --- |
| D | 36 | {"completed": 36} |
| E | 18 | {"completed": 18} |
| F | 18 | {"completed": 18} |
| G | 18 | {"completed": 18} |


Tổng số run: **90**. Mọi status được liệt kê (không có run failed/timed_out nào trong 90 run đã commit).


## CVE historical (D7)

| status | số CVE |
| --- | --- |
| blocked | 1 |
| literature_only | 1 |
| partially_reproduced | 3 |
| reproduced | 2 |


Tổng: **7** CVE.


## Corpus registry (D1–D8)

| id | label | artifacts |
| --- | --- | --- |
| D1 | synthetic | 1 |
| D2 | synthetic | 1 |
| D3 | synthetic | 1 |
| D4 | synthetic | 1 |
| D5 | synthetic | 1 |
| D6 | synthetic | 3 |
| D7 | historical | 8 |
| D8 | ctf-style | 9 |


## Biểu đồ
![architecture-zones](figures/architecture-zones.png)

![baseline-scaling](figures/baseline-scaling.png)

![corpus-coverage](figures/corpus-coverage.png)

![cve-status](figures/cve-status.png)

![model-overview](figures/model-overview.png)

![system-topology](figures/system-topology.png)

![track-d-queries](figures/track-d-queries.png)

![track-d-success-vs-q](figures/track-d-success-vs-q.png)

![track-e-success-vs-n](figures/track-e-success-vs-n.png)

![transaction-flow](figures/transaction-flow.png)

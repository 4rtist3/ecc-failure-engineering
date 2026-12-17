# Portfolio reproducibility report (L06)

Tổng hợp **chỉ từ artifact thật** (`runs/`, `data/public-corpus/`). Hiện cả run failed/timed_out. Không chứa private key — chỉ trạng thái/fingerprint.

## Runs theo track

| track | tổng run | theo status |
| --- | --- | --- |
| D | 15 | {"completed": 15} |
| E | 9 | {"completed": 9} |
| F | 9 | {"completed": 9} |
| G | 9 | {"completed": 9} |


Tổng số run: **42**. Mọi status được liệt kê (gồm failed/timed_out).


## CVE historical (D7)

| status | số CVE |
| --- | --- |
| literature_only | 2 |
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
| D7 | historical | 7 |
| D8 | ctf-style | 4 |


## Biểu đồ
![architecture-zones](figures/architecture-zones.png)

![baseline-scaling](figures/baseline-scaling.png)

![corpus-coverage](figures/corpus-coverage.png)

![cve-status](figures/cve-status.png)

![system-topology](figures/system-topology.png)

![track-d-queries](figures/track-d-queries.png)

![transaction-flow](figures/transaction-flow.png)

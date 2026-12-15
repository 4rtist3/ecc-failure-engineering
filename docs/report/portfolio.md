# Portfolio reproducibility report (L06)

Tổng hợp **chỉ từ artifact thật** (`runs/`, `data/public-corpus/`). Hiện cả run failed/timed_out. Không chứa private key — chỉ trạng thái/fingerprint.

## Runs theo track

| track | tổng run | theo status |
| --- | --- | --- |
| D | 10 | {"completed": 10} |
| E | 6 | {"completed": 6} |
| F | 6 | {"completed": 6} |
| G | 7 | {"completed": 7} |


Tổng số run: **29**. Mọi status được liệt kê (gồm failed/timed_out).


## CVE historical (D7)

| status | số CVE |
| --- | --- |
| literature_only | 1 |
| partially_reproduced | 3 |
| reproduced | 2 |


Tổng: **6** CVE.


## Corpus registry (D1–D8)

| id | label | artifacts |
| --- | --- | --- |
| D1 | synthetic | 1 |
| D2 | synthetic | 1 |
| D3 | synthetic | 1 |
| D4 | synthetic | 1 |
| D5 | synthetic | 1 |
| D6 | synthetic | 2 |
| D7 | historical | 6 |
| D8 | ctf-style | 4 |


## Biểu đồ
![baseline-scaling](figures/baseline-scaling.png)

![corpus-coverage](figures/corpus-coverage.png)

![cve-status](figures/cve-status.png)

![track-d-queries](figures/track-d-queries.png)

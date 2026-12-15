/** Static description of each fault track — the same facts as `deploy/profiles/*.yaml`.
 *  Live outcomes never come from here: they are read from the bundled runs. */
export interface TrackInfo {
  title: string;
  target: string;
  control: string;
  parameter: string;
  vulnerable: string;
  fixed: string;
  attackOk: string;
  attackBlocked: string;
  clue: string;
}

export const TRACKS: Record<string, TrackInfo> = {
  D: {
    title: "Invalid-curve / small-subgroup oracle",
    target: "ECDH receiver (bên nhận envelope)",
    control: "SEC-C01",
    parameter: "receiver.validate_point",
    vulnerable: "false",
    fixed: "true",
    attackOk: "recovered",
    attackBlocked: "blocked",
    clue: "Nhận điểm ngoài curve → oracle nhiều đường cong nhỏ → CRT hồi khóa",
  },
  E: {
    title: "Nonce bias → HNP + LLL",
    target: "Signer (ECDSA)",
    control: "SEC-N01",
    parameter: "signer.nonce",
    vulnerable: "msb_zero",
    fixed: "deterministic",
    attackOk: "recovered",
    attackBlocked: "not_recovered",
    clue: "8 bit cao của nonce luôn bằng 0 → ẩn số lưới → hồi khóa riêng",
  },
  F: {
    title: "Timing side-channel",
    target: "Nhân vô hướng (scalar multiplication)",
    control: "SEC-F01",
    parameter: "timing.build",
    vulnerable: "vuln",
    fixed: "fixed",
    attackOk: "detected",
    attackBlocked: "not_detected",
    clue: "Build variable-time để lộ phụ thuộc bit của số mũ; constant-time che đi",
  },
  G: {
    title: "Verifier chấp nhận chữ ký tương đương",
    target: "Verifier",
    control: "SEC-V01",
    parameter: "verifier.enforce_low_s",
    vulnerable: "false",
    fixed: "true",
    attackOk: "accepted_invalid",
    attackBlocked: "enforced",
    clue: "Không ép low-s → một chữ ký có hai dạng hợp lệ (malleability)",
  },
};

export const TRACK_TITLES: Record<string, string> = {
  A: "Baseline — ECDLP toy",
  B: "Baseline — weak curve (Pohlig–Hellman)",
  C: "Baseline — nonce reuse",
};

/** Vietnamese caption for the charts `lab.reporting.charts` emits; the file name when unknown. */
export const FIGURE_CAPTIONS: Record<string, string> = {
  "baseline-scaling.png": "Đường cơ sở ECDLP — công sức theo độ lớn đường cong",
  "corpus-coverage.png": "Độ phủ corpus D1–D7 theo trường của schema",
  "cve-status.png": "Trạng thái các CVE trong dossier D7",
  "track-e-success-vs-n.png": "Track E — tỷ lệ hồi khóa theo số mẫu N (sweep, có CI 95%)",
  "track-d-queries.png": "Track D — số truy vấn oracle, bản lỗi so với bản vá",
};

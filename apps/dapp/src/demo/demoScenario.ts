/** The built-in demo script: what a presenter does, what the audience should hear, and which view
 *  shows it. Every step's "done" flag is derived from what actually happened in this session
 *  (a quote came back, an order was confirmed, the evidence bundle contains a verified cycle) —
 *  nothing here writes to the chain or to the backend. */
import type { View } from "../overview/Overview.js";
import type { LabRun } from "../lib/labRuns.js";
import { isFaultProfile } from "../lib/config.js";

export interface DemoState {
  /** Wallet connected on the lab chain. */
  connected: boolean;
  /** Faucet drip returned a receipt or the token balance is non-zero. */
  funded: boolean;
  /** A quote came back from the backend. */
  quoted: boolean;
  /** Backend accepted the encrypted order (202). */
  submitted: boolean;
  /** The relayer's transaction was confirmed. */
  confirmed: boolean;
  /** The read-only evidence view has been opened. */
  labSeen: boolean;
  /** The bundle holds a run of the faulty build the attack got through. */
  attackShown: boolean;
  /** The bundle holds a verified cycle (faulty → parameter change → same attack blocked). */
  fixedShown: boolean;
}

export const INITIAL_DEMO: DemoState = {
  connected: false, funded: false, quoted: false, submitted: false, confirmed: false, labSeen: false, attackShown: false, fixedShown: false,
};

export interface DemoStep {
  id: string;
  title: string;
  /** One line: the action to take. */
  line: string;
  /** What the presenter says out loud. */
  narrator: string;
  view: View;
  done: (s: DemoState) => boolean;
  /** Where to look / what to click once the view is open. */
  hint: string;
}

export const DEMO_STEPS: DemoStep[] = [
  {
    id: "connect", title: "Kết nối ví", view: "overview",
    line: "Ở trang Tổng quan, bấm Kết nối ví ở góc trên bên phải.",
    narrator: "Hệ thống là một sàn swap Web3. Người dùng ký quyền đổi token, backend chuyển tiếp, hợp đồng tự kiểm tra rồi thực hiện. Ví mock là tài khoản anvil #1 trên chain lab — không có tài sản thật.",
    hint: "Trang Tổng quan: sơ đồ 4 bước vòng lặp, trạng thái backend/chain, profile đang phục vụ. DApp không có nút đổi profile.",
    done: (s) => s.connected,
  },
  {
    id: "fund", title: "Nhận token lab", view: "swap",
    line: "Trong trang Giao dịch, thẻ “Tài sản” dưới khối lệnh, bấm Nhận token lab.",
    narrator: "Faucet mint một lượng LBA và LBB cố định. Token chỉ tồn tại trên chain lab. Approve sau này chỉ cấp đúng lượng cho Router — backend không giữ token của ai.",
    hint: "Cột trái: khối lệnh, dưới đó là thẻ “Tài sản” → “Nhận token lab”; số dư LBA/LBB tự cập nhật theo block.",
    done: (s) => s.funded,
  },
  {
    id: "quote", title: "Quote theo block", view: "swap",
    line: "Ở trang Giao dịch, cột trái khối lệnh: nhập 10 vào ô amount rồi chờ khối quote hiện ra.",
    narrator: "Quote gọi thẳng hợp đồng pool theo reserve của block hiện tại — kèm số block. Quote không bảo đảm thực thi: minOut rào trượt giá do người dùng chọn.",
    hint: "Khối lệnh (cột trái): amount, token vào/ra, trượt giá; khối quote hiện “Nhận khoảng”, “Tối thiểu nhận”, “Quote tại block”. Giữa là chart pool + giá, phải là “Giao dịch gần nhất”.",
    done: (s) => s.quoted,
  },
  {
    id: "sign", title: "Xem lại → Approve → Ký EIP-712", view: "swap",
    line: "Bấm Xem lại, nếu chưa đủ allowance thì bấm Approve Router, rồi bấm Ký lệnh.",
    narrator: "Ví ký EIP-712 cho đúng 8 trường của lệnh: người nhận, lượng vào, minOut, nonce, hạn. Khóa không rời ví. Approve đúng lượng nên Router chỉ kéo được đúng lượng đó.",
    hint: "Panel xem lại hiện dưới khối lệnh (người nhận, minOut, hạn);approve → ký → gửi → xác nhận hiển thị trong panel, tổng quan ở trang Lịch sử lệnh.",
    done: (s) => s.submitted,
  },
  {
    id: "confirm", title: "Chờ xác nhận", view: "history",
    line: "Vào trang Lịch sử lệnh và theo dõi: received → validated → submitted → confirmed.",
    narrator: "Backend nhận envelope đã mã hóa (ECDH-ES + A256GCM), relayer trả gas và gửi giao dịch. “Đã nhận lệnh” chưa phải thành công — chỉ receipt confirmed mới là swap xong. Gửi lại cùng lệnh là idempotent, replay bị Router từ chối.",
    hint: "Trang “Lịch sử lệnh”: vòng đời lệnh ở trên, danh sách lệnh của ví tự cập nhật ở dưới; bấm order hash để xem tx và lý do (nếu có). Hoạt động pool (Swap/Mint/Burn) ở trang Thị trường.",
    done: (s) => s.confirmed,
  },
  {
    id: "attack", title: "Tấn công bản lỗi", view: "lab",
    line: "Mở trang Kết quả lab, lọc profile của một track lỗi (vd. “D_missing_validation”), mở một run có attack_succeeded = true.",
    narrator: "Giờ là phần mật mã. Mỗi profile là một file parameter. Mỗi track có một profile lỗi, tắt đúng một control: nhận điểm ngoài curve khi giải mã, nonce MSB bằng 0, build variable-time, verifier nhận chữ ký tương đương. Cùng tấn công chạy trên target đó thì xuyên qua — hồi được khóa, đo được timing, chữ ký không hợp lệ vẫn được nhận.",
    hint: "Lọc “profile” = D_missing_validation (hoặc E_/F_/G_); bấm run_id để mở manifest: fault_params, attack_succeeded, số mẫu, ngân sách.",
    done: (s) => s.attackShown,
  },
  {
    id: "fixed", title: "Đổi parameter → tấn công lại thất bại", view: "lab",
    line: "Trong cùng track, mở run “fixed” và run “cycle”: verdict phải là fixed_verified.",
    narrator: "Tấn công giữ nguyên ở cả hai lần — không đổi corpus, seed hay ngân sách. Khác biệt duy nhất là parameter của target. Kết quả: cùng tấn công bị chặn, 0/5 residues, timing không phân biệt được, chữ ký không hợp lệ bị từ chối. Đó là bằng chứng lỗi nằm ở đâu và đã bị chặn thế nào.",
    hint: "Mỗi thẻ track: cột “Bản lỗi” → cột “Bản vá”; verdict vòng lặp ở trang Tổng quan. Hệ thống chỉ đọc — không có nút chạy lại từ UI.",
    done: (s) => s.fixedShown,
  },
];

/** Steps 6–7 are proven by the evidence bundle alone: a run of the faulty build the attack got through,
 *  and a verified cycle (faulty → parameter change → same attack blocked). Read-only. */
export function evidenceFlags(runs: LabRun[]): Pick<DemoState, "attackShown" | "fixedShown"> {
  return {
    attackShown: runs.some((r) => isFaultProfile(r.profile) && r.attack_succeeded === true),
    fixedShown: runs.some((r) => r.outcome === "fixed_verified"),
  };
}

/** First step that is not done yet; null when the whole script is complete. */
export function currentStep(state: DemoState): { index: number; step: DemoStep | null } {
  const index = DEMO_STEPS.findIndex((st) => !st.done(state));
  return { index, step: index === -1 ? null : DEMO_STEPS[index] };
}

export function doneCount(state: DemoState): number {
  return DEMO_STEPS.filter((st) => st.done(state)).length;
}

/** Marks a step as done by hand (the presenter already showed it before opening the drawer). */
export function markDone(state: DemoState, id: string): DemoState {
  const st = DEMO_STEPS.find((x) => x.id === id);
  if (!st) return state;
  return { ...state, ...flagsFor(st.id) };
}

/** The boolean(s) a manual "mark done" sets for a step. */
function flagsFor(id: string): Partial<DemoState> {
  switch (id) {
    case "connect": return { connected: true };
    case "fund": return { funded: true };
    case "quote": return { quoted: true };
    case "sign": return { submitted: true };
    case "confirm": return { confirmed: true };
    case "attack": return { labSeen: true, attackShown: true };
    case "fixed": return { labSeen: true, fixedShown: true };
    default: return {};
  }
}

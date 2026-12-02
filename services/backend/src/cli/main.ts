import { parseArgs } from "node:util";
import type { Hex } from "viem";
import { cliSubmit } from "./submit.js";

// Default key = anvil account #1 (public dev key) — lab chain only.
const ANVIL1: Hex = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";

const { positionals, values } = parseArgs({
  allowPositionals: true,
  options: {
    api: { type: "string", default: "http://127.0.0.1:8080" },
    rpc: { type: "string", default: "http://127.0.0.1:8545" },
    from: { type: "string", default: "LBA" },
    amount: { type: "string", default: "1" },
    key: { type: "string" },
  },
});

const [cmd, arg] = positionals;
if (cmd === "submit") {
  const r = await cliSubmit({
    apiUrl: values.api!, rpcUrl: values.rpc!, privateKey: (values.key as Hex) ?? ANVIL1,
    from: values.from === "LBB" ? "LBB" : "LBA", amount: values.amount!,
  });
  console.log(JSON.stringify(r));
} else if (cmd === "status" && arg) {
  console.log(JSON.stringify(await (await fetch(`${values.api}/orders/${arg}`)).json()));
} else {
  console.error("usage: cli submit [--from LBA|LBB] [--amount 1] | cli status <orderHash>");
  process.exit(2);
}

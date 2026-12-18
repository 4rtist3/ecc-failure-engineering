// node-forge raw verification for D5 fixtures (stdin: one tab-separated normalized fixture per line).
// Input line: kind \t pubHex \t msgHex \t sigHex. Output: first line "NF <version>", then one verdict
// per input line: "accept" | "reject" | "error: <reason>".
// Run with node-forge@1.3.3 on NODE_PATH (the committed verdict cache is produced by
// scripts/d5_node_forge_refresh.sh; tests replay that cache when node-forge is not installed).
'use strict';
const fs = require('fs');
const forge = require('node-forge');
const version = require('node-forge/package.json').version;

const SPKI = {
  secp256k1: '3056301006072a8648ce3d020106052b8104000a034200',
  p256: '3059301306072a8648ce3d020106082a8648ce3d030107034200',
};

function verifyLine(line) {
  const [kind, pubHex, msgHex, sigHex] = line.split('\t');
  const msg = forge.util.hexToBytes(msgHex);
  const sig = forge.util.hexToBytes(sigHex);
  try {
    if (kind === 'ed25519') {
      const ok = forge.pki.ed25519.verify({
        message: msg, encoding: 'binary', signature: sig, publicKey: forge.util.hexToBytes(pubHex),
      });
      return ok ? 'accept' : 'reject';
    }
    const curve = kind === 'secp256k1-digest' ? 'secp256k1' : 'p256';
    const der = SPKI[curve] + pubHex;
    const key = forge.pki.publicKeyFromAsn1(forge.asn1.fromDer(forge.util.hexToBytes(der)));
    let digest;
    if (kind === 'secp256k1-digest') {
      digest = msg;  // raw 32-byte digest
    } else if (kind === 'p256-sha256') {
      const md = forge.md.sha256.create();
      md.update(msg);
      digest = md.digest().bytes();
    } else {
      return 'error: unknown kind ' + kind;
    }
    return key.verify(digest, sig) ? 'accept' : 'reject';
  } catch (e) {
    return 'error: ' + (e && e.message ? e.message : String(e));
  }
}

const lines = fs.readFileSync(0, 'utf8').split('\n').filter(Boolean);
process.stdout.write('NF ' + version + '\n');
for (const line of lines) process.stdout.write(verifyLine(line) + '\n');

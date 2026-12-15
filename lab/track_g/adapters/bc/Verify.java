// Bouncy Castle raw-signature verifier for the Track G differential (library-level, no policy).
// stdin: one case per line, tab-separated:  kind \t pub_hex \t msg_hex \t sig_hex
//   kind = secp256k1-digest | p256-sha256 | ed25519
//   secp256k1-digest: msg is the 32-byte digest, sig is DER   (ECDSASigner.verifySignature on the digest)
//   p256-sha256     : msg is the signing input, sig is DER    (SHA-256 then ECDSA over P-256)
//   ed25519         : raw 32-byte pub, raw message, raw 64-byte sig (Ed25519Signer)
// stdout: one verdict per line: accept | reject | error:<exception class>. First line: "BC <version>".
import java.math.BigInteger;
import java.io.*;
import java.security.MessageDigest;
import org.bouncycastle.asn1.*;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.crypto.params.*;
import org.bouncycastle.crypto.signers.*;
import org.bouncycastle.util.encoders.Hex;

public class Verify {
    static boolean ecdsa(String curve, byte[] pub, byte[] digest, byte[] der) throws Exception {
        X9ECParameters x9 = CustomNamedCurves.getByName(curve);
        ECDomainParameters dp = new ECDomainParameters(x9.getCurve(), x9.getG(), x9.getN(), x9.getH());
        ECPublicKeyParameters pk = new ECPublicKeyParameters(x9.getCurve().decodePoint(pub), dp);
        ASN1Sequence seq;
        try (ASN1InputStream in = new ASN1InputStream(der)) {
            seq = (ASN1Sequence) in.readObject();
            if (in.readObject() != null || seq.size() != 2) return false;
        } catch (Exception e) { return false; }  // malformed DER = not a valid signature
        BigInteger r = ((ASN1Integer) seq.getObjectAt(0)).getValue();
        BigInteger s = ((ASN1Integer) seq.getObjectAt(1)).getValue();
        ECDSASigner v = new ECDSASigner();
        v.init(false, pk);
        return v.verifySignature(digest, r, s);
    }
    public static void main(String[] a) throws Exception {
        System.out.println("BC " + new org.bouncycastle.jce.provider.BouncyCastleProvider().getVersion());
        BufferedReader br = new BufferedReader(new InputStreamReader(System.in));
        String line;
        while ((line = br.readLine()) != null) {
            String[] p = line.split("\t", -1);
            try {
                byte[] pub = Hex.decode(p[1]), msg = Hex.decode(p[2]), sig = Hex.decode(p[3]);
                boolean ok;
                switch (p[0]) {
                    case "secp256k1-digest": ok = ecdsa("secp256k1", pub, msg, sig); break;
                    case "p256-sha256": ok = ecdsa("secp256r1", pub, MessageDigest.getInstance("SHA-256").digest(msg), sig); break;
                    case "ed25519": {
                        Ed25519Signer s = new Ed25519Signer();
                        s.init(false, new Ed25519PublicKeyParameters(pub, 0));
                        s.update(msg, 0, msg.length);
                        ok = s.verifySignature(sig); break; }
                    default: throw new IllegalArgumentException(p[0]);
                }
                System.out.println(ok ? "accept" : "reject");
            } catch (Exception e) { System.out.println("error:" + e.getClass().getSimpleName()); }
        }
    }
}

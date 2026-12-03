// CVE-2015-7940: Bouncy Castle pre-1.51 does not validate that an EC public point lies on
// the curve before ECDH. We build an OFF-CURVE point on the P-256 field and run the basic
// ECDH agreement. A vulnerable version (<=1.50) computes the shared secret without
// complaint (invalid_accepted=true); 1.51 rejects the point (invalid_accepted=false).
import java.math.BigInteger;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.asn1.sec.SECNamedCurves;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.agreement.ECDHBasicAgreement;
import org.bouncycastle.math.ec.ECPoint;

public class BcInvalidCurve {
  public static void main(String[] args) {
    try {
      X9ECParameters x9 = SECNamedCurves.getByName("secp256r1");
      ECDomainParameters dom = new ECDomainParameters(x9.getCurve(), x9.getG(), x9.getN(), x9.getH());
      // Our own valid private key.
      ECPrivateKeyParameters priv = new ECPrivateKeyParameters(BigInteger.valueOf(12345), dom);
      // An OFF-CURVE point: (1,1) does not satisfy the P-256 equation.
      ECPoint bad = x9.getCurve().createPoint(BigInteger.ONE, BigInteger.ONE);
      ECPublicKeyParameters pub = new ECPublicKeyParameters(bad, dom);
      ECDHBasicAgreement agree = new ECDHBasicAgreement();
      agree.init(priv);
      BigInteger secret = agree.calculateAgreement(pub);
      System.out.print("{\"invalid_accepted\": true, \"secret_bits\": " + secret.bitLength() + "}");
    } catch (Throwable t) {
      String msg = String.valueOf(t.getMessage()).replace("\"", "'");
      System.out.print("{\"invalid_accepted\": false, \"rejected_by\": \"" + msg + "\"}");
    }
  }
}

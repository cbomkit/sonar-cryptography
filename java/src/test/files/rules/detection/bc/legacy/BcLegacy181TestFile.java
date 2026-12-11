import org.bouncycastle.crypto.CipherParameters;
import org.bouncycastle.crypto.engines.ISAPEngine;
import org.bouncycastle.pqc.legacy.crypto.ntru.NTRUEngine;

/** ISAPEngine, and NTRUEngine in pqc.legacy.crypto, which no rule matched before. */
public class BcLegacy181TestFile {

    void isap(CipherParameters key) {
        ISAPEngine engine = new ISAPEngine(ISAPEngine.IsapType.ISAP_A_128A); // Noncompliant {{(AuthenticatedEncryption) Isap-A-128a}}
        engine.init(true, key);
    }

    void ntru(CipherParameters key) {
        NTRUEngine engine = new NTRUEngine(); // Noncompliant {{(PublicKeyEncryption) NTRUEncrypt}}
        engine.init(true, key);
    }
}

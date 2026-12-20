import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.crypto.ECDSASigner;
import java.security.interfaces.ECPrivateKey;

class SignerFactory {
    static JWSSigner create(ECPrivateKey key) throws JOSEException {
        return new ECDSASigner(key);
    }

    static TokenSigner issuer(ECPrivateKey key) throws JOSEException {
        return new TokenSigner(create(key));
    }
}

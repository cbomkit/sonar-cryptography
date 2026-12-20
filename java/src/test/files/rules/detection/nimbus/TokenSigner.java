import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;

class TokenSigner {
    private final JWSSigner signer;

    TokenSigner(JWSSigner signer) {
        this.signer = signer;
    }

    SignedJWT issue(JWTClaimsSet claims) throws JOSEException {
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.ES256).build(), claims); // Noncompliant {{(Signature) ECDSA-secp256r1-SHA-256}}
        jwt.sign(signer);
        return jwt;
    }
}

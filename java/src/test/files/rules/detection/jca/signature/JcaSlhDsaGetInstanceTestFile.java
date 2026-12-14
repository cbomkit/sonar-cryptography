import java.security.GeneralSecurityException;
import java.security.KeyPairGenerator;
import java.security.Signature;

public class JcaSlhDsaGetInstanceTestFile {
    public void test() throws GeneralSecurityException {
        Signature.getInstance("SLH-DSA"); // Noncompliant {{(Signature) SLH-DSA}}
        KeyPairGenerator.getInstance("SLH-DSA-SHA2-128s"); // Noncompliant {{(Key) SLH-DSA}}
        Signature.getInstance("SLH-DSA-SHAKE-256F", "BC"); // Noncompliant {{(Signature) SLH-DSA-SHAKE-256f}}
        Signature.getInstance("2.16.840.1.101.3.4.3.20"); // Noncompliant {{(Signature) SLH-DSA-SHA2-128s}}
        Signature.getInstance("SLH-DSA-SHA2-128S-WITH-SHA256"); // Noncompliant {{(Signature) HashSLH-DSA-SHA2-128s-SHA-256}}
        Signature.getInstance("OID.2.16.840.1.101.3.4.3.18"); // Noncompliant {{(Signature) ML-DSA-65}}
        Signature.getInstance("2.16.840.1.101.3.4.3.99"); // Noncompliant {{(Unknown) 2.16.840.1.101.3.4.3.99}}
        Signature.getInstance("SLH-DSA-SHAKE-192F-WITH-SHAKE256"); // Noncompliant {{(Signature) HashSLH-DSA-SHAKE-192f-SHAKE256}}
        Signature.getInstance("SLH-DSA-SHA2-128S-WITH-SHA512"); // Noncompliant {{(Unknown) SLH-DSA-SHA2-128S-WITH-SHA512}}
        Signature.getInstance("HASH-SLH-DSA"); // Noncompliant {{(Signature) HashSLH-DSA}}
        Signature.getInstance("2.16.840.1.101.3.4.3.32"); // Noncompliant {{(Signature) HashML-DSA-44-SHA-512}}
    }
}

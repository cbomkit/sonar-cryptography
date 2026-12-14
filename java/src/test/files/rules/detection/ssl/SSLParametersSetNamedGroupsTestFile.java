import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;

public class SSLParametersSetNamedGroupsTestFile {

    // Issue #574, C04: the parameters come from the engine itself.
    void engine() throws Exception {
        SSLEngine engine = SSLContext.getDefault().createSSLEngine();
        SSLParameters parameters = engine.getSSLParameters();
        // Noncompliant@+1 {{(TLS) TLS}}
        parameters.setNamedGroups(new String[] { "X25519MLKEM768" });
        engine.setSSLParameters(parameters);
    }

    void alternatives(SSLSocket socket) {
        SSLParameters parameters = new SSLParameters();
        String[] groups = { "x25519", "X25519MLKEM1024", "secp256r1" };
        // One TLS issue for this call; both recognized groups reach the CBOM.
        // Noncompliant@+1 {{(TLS) TLS}}
        parameters.setNamedGroups(groups);
        socket.setSSLParameters(parameters);
    }

    void unknown(SSLEngine engine, String[] configured) {
        SSLParameters parameters = engine.getSSLParameters();
        parameters.setNamedGroups(configured);
        engine.setSSLParameters(parameters);
    }

    void unused() {
        SSLParameters parameters = new SSLParameters();
        parameters.setNamedGroups(new String[] { "MLKEM512" });
    }
}

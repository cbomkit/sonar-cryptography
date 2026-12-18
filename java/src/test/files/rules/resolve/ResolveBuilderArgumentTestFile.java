package com.ibm.example;

import static com.nimbusds.jose.JWSAlgorithm.ES256;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.Payload;
import java.text.ParseException;

public class ResolveBuilderArgumentTestFile {

    static final class Other {
        static final JWSAlgorithm ES256 = JWSAlgorithm.RS256;
    }

    void inline(JWSSigner signer, Payload body) throws JOSEException {
        JWSObject direct = new JWSObject(new JWSHeader(JWSAlgorithm.ES256), body); // Noncompliant {{ES256}}
        direct.sign(signer);

        JWSObject built = new JWSObject(new JWSHeader.Builder(JWSAlgorithm.ES256).build(), body); // Noncompliant {{ES256}}
        built.sign(signer);

        JWSObject keyed = new JWSObject(new JWSHeader.Builder(JWSAlgorithm.ES384).keyID("ES256").build(), body); // Noncompliant {{ES384}}
        keyed.sign(signer);

        JWSObject wrapped = new JWSObject(((new JWSHeader.Builder(JWSAlgorithm.ES512)).type(JOSEObjectType.JWT)).build(), body); // Noncompliant {{ES512}}
        wrapped.sign(signer);
    }

    void locals(JWSSigner signer, Payload body) throws JOSEException {
        JWSHeader.Builder first = new JWSHeader.Builder(JWSAlgorithm.PS256);
        JWSHeader.Builder second = new JWSHeader.Builder(JWSAlgorithm.PS384).keyID("k");
        second.type(JOSEObjectType.JWT);
        JWSHeader header = second.build();

        JWSObject fromSecond = new JWSObject(header, body); // Noncompliant {{PS384}}
        JWSObject fromFirst = new JWSObject(first.build(), body); // Noncompliant {{PS256}}
        fromFirst.sign(signer);
        fromSecond.sign(signer);
    }

    void unknown(JWSSigner signer, Payload body, String json, boolean flag, JWSHeader.Builder given)
            throws JOSEException, ParseException {
        JWSObject parsed = JWSObject.parse(json);
        JWSObject copied = new JWSObject(parsed.getHeader(), body); // Noncompliant {{-}}
        copied.sign(signer);

        JWSObject reparsed = new JWSObject(JWSHeader.parse(json), body); // Noncompliant {{-}}
        reparsed.sign(signer);

        JWSObject fromBuilderCopy = new JWSObject(new JWSHeader.Builder(parsed.getHeader()).build(), body); // Noncompliant {{-}}
        fromBuilderCopy.sign(signer);

        JWSObject fromParameter = new JWSObject(given.build(), body); // Noncompliant {{-}}
        fromParameter.sign(signer);

        JWSHeader.Builder reassigned = new JWSHeader.Builder(JWSAlgorithm.HS256);
        if (flag) {
            reassigned = new JWSHeader.Builder(JWSAlgorithm.HS512);
        }
        JWSObject ambiguous = new JWSObject(reassigned.build(), body); // Noncompliant {{-}}
        ambiguous.sign(signer);

        JWSHeader.Builder escaped = new JWSHeader.Builder(JWSAlgorithm.HS384);
        configure(escaped);
        JWSObject configured = new JWSObject(escaped.build(), body); // Noncompliant {{-}}
        configured.sign(signer);

        JWSHeader.Builder undeclared = new JWSHeader.Builder(JWSAlgorithm.RS384);
        JWSObject customized = new JWSObject(undeclared.customParam("alg", "none").build(), body); // Noncompliant {{-}}
        customized.sign(signer);
    }

    void constants(JWSSigner signer, Payload body) throws JOSEException {
        JWSObject imported = new JWSObject(new JWSHeader.Builder(ES256).build(), body); // Noncompliant {{ES256}}
        imported.sign(signer);

        JWSObject shadowed = new JWSObject(new JWSHeader.Builder(Other.ES256).build(), body); // Noncompliant {{RS256}}
        shadowed.sign(signer);
    }

    private static void configure(JWSHeader.Builder builder) {
        builder.keyID("k");
    }
}

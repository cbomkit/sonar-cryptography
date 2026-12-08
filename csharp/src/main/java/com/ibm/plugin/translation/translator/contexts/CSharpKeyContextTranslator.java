/*
 * Sonar Cryptography Plugin
 * Copyright (C) 2024 PQCA
 *
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to you under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.ibm.plugin.translation.translator.contexts;

import com.ibm.engine.language.csharp.tree.CSharpTree;
import com.ibm.engine.model.Algorithm;
import com.ibm.engine.model.Curve;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.IterationCount;
import com.ibm.engine.model.KeyAction;
import com.ibm.engine.model.KeySize;
import com.ibm.engine.model.ParameterIdentifier;
import com.ibm.engine.model.SaltSize;
import com.ibm.engine.model.ValueAction;
import com.ibm.engine.model.context.DetectionContext;
import com.ibm.engine.model.context.PrivateKeyContext;
import com.ibm.engine.model.context.PublicKeyContext;
import com.ibm.engine.model.context.SecretKeyContext;
import com.ibm.engine.rule.IBundle;
import com.ibm.mapper.IContextTranslation;
import com.ibm.mapper.model.EllipticCurve;
import com.ibm.mapper.model.IAlgorithm;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Key;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.NumberOfIterations;
import com.ibm.mapper.model.ParameterSetIdentifier;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.model.PublicKey;
import com.ibm.mapper.model.SaltLength;
import com.ibm.mapper.model.SecretKey;
import com.ibm.mapper.model.algorithms.DSA;
import com.ibm.mapper.model.algorithms.ECDH;
import com.ibm.mapper.model.algorithms.ECDSA;
import com.ibm.mapper.model.algorithms.HKDF;
import com.ibm.mapper.model.algorithms.KDFCounter;
import com.ibm.mapper.model.algorithms.MGF1;
import com.ibm.mapper.model.algorithms.MLDSA;
import com.ibm.mapper.model.algorithms.MLKEM;
import com.ibm.mapper.model.algorithms.PBKDF1;
import com.ibm.mapper.model.algorithms.PBKDF2;
import com.ibm.mapper.model.algorithms.RSA;
import com.ibm.mapper.model.algorithms.SPHINCSPlus;
import com.ibm.mapper.model.algorithms.X25519;
import com.ibm.mapper.model.curves.Secp256r1;
import com.ibm.mapper.model.functionality.Decapsulate;
import com.ibm.mapper.model.functionality.Encapsulate;
import com.ibm.mapper.model.functionality.Generate;
import com.ibm.mapper.model.functionality.KeyDerivation;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Locale;
import java.util.Optional;
import javax.annotation.Nonnull;

/** Translates {@link com.ibm.engine.model.context.KeyContext} detections for .NET APIs. */
public final class CSharpKeyContextTranslator implements IContextTranslation<CSharpTree> {

    @Override
    public @Nonnull Optional<INode> translate(
            @Nonnull IBundle bundleIdentifier,
            @Nonnull IValue<CSharpTree> value,
            @Nonnull DetectionContext detectionContext,
            @Nonnull DetectionLocation detectionLocation) {

        if (value instanceof ValueAction<?>) {
            String kind = detectionContext.get("kind").orElse("");
            final Optional<INode> algorithm =
                    switch (kind) {
                        case "RSA" -> Optional.of(new RSA(detectionLocation));
                        case "ECDSA" -> Optional.of(new ECDSA(detectionLocation));
                        case "ECDH" -> Optional.of(new ECDH(detectionLocation));
                        // X25519 (DotNetX25519DiffieHellman.java): reuses the existing X25519
                        // mapper
                        // model class (already used by the JCA XDH/X25519 and Go crypto/ecdh
                        // translations) — no new mapper model class was needed. See that rule
                        // class's
                        // javadoc for why X25519DiffieHellman's API shape (no Create(), no
                        // DeriveKeyMaterial/FromHash/FromHmac/Tls, no settable KeySize) differs
                        // from
                        // ECDiffieHellman's.
                        case "X25519" -> Optional.of(new X25519(detectionLocation));
                        case "DSA" -> Optional.of(new DSA(detectionLocation));
                        // MGF1 (DotNetLegacyFormatters.java, PKCS1MaskGenerationMethod): reuses the
                        // existing MGF1 mapper model class (already used by JcaMGFMapper/
                        // JcaOAEPPaddingMapper for JCA's OAEP padding translation) — no new mapper
                        // model
                        // class was needed. KeyContext is reused here purely as the generic
                        // "identify
                        // which standalone algorithm was just constructed" context already used for
                        // the
                        // other cases in this switch, not because MGF1 is a "key" algorithm per se
                        // — see
                        // that rule class's javadoc for the full rationale.
                        case "MGF1" -> Optional.of(new MGF1(detectionLocation));
                        // ML-KEM (DotNetMLKem.java): generic top-level node. The parameter set
                        // (when
                        // captured — see the ParameterIdentifier branch below) is attached as a
                        // child by
                        // the tree-shape-preserving translation process, yielding "ML-KEM-768" etc.
                        // via
                        // MLKEM#asString(). Reuses the mapper model class already used by the JCA,
                        // BouncyCastle and Go crypto/mlkem translations — no new model class
                        // needed.
                        case "KEM" -> Optional.of(new MLKEM(detectionLocation));
                        // ML-DSA (DotNetMLDsa.java): generic top-level node, same shape as the
                        // "KEM" case
                        // above. The parameter set (when captured — see the ParameterIdentifier
                        // branch
                        // below) is attached as a child, yielding
                        // "ML-DSA-44"/"ML-DSA-65"/"ML-DSA-87" via
                        // MLDSA#asString(). Reuses the MLDSA mapper model class that already
                        // existed
                        // (added alongside MLKEM) — no new model class needed for plain ML-DSA.
                        // "MLDSA_COMPOSITE" (CompositeMLDsa/CompositeMLDsaCng) intentionally maps
                        // to the
                        // very same MLDSA node: no composite/hybrid algorithm concept exists yet in
                        // the
                        // mapper model (verified: grep -rl "Composite\|Hybrid" mapper/ found
                        // nothing), so
                        // rather than fabricate one or drop the detection, the full
                        // CompositeMLDsaAlgorithm
                        // name (e.g. "MLDsa44WithECDsaP256") is captured verbatim as the
                        // ParameterSetIdentifier below — see DotNetMLDsa's class javadoc for the
                        // full
                        // rationale and the recommendation for a future proper composite/hybrid
                        // model.
                        case "MLDSA", "MLDSA_COMPOSITE" ->
                                Optional.of(new MLDSA(detectionLocation));
                        // SLH-DSA (DotNetSlhDsa.java): generic top-level node, same shape as the
                        // "MLDSA"
                        // case above. The parameter set (when captured — see the
                        // ParameterIdentifier
                        // branch below) is attached as a child, yielding e.g. "SLH-DSA-SHA2-128s"
                        // via
                        // SPHINCSPlus#asString(). Reuses the SPHINCSPlus mapper model class that
                        // already
                        // existed (used by the BouncyCastle SPHINCSPlusSigner translation) — no new
                        // model
                        // class needed, per the class's "SLH-DSA .. Other Names: SPHINCS+"
                        // documentation.
                        case "SLHDSA" -> Optional.of(new SPHINCSPlus(detectionLocation));
                        case "KDF" -> Optional.of(new PBKDF2(detectionLocation));
                        // Key derivation functions (DotNetKeyDerivation.java): HKDF and
                        // SP800108HmacCounterKdf's static one-shot calls, and PasswordDeriveBytes's
                        // constructor, map directly to their KDF algorithm model node — the class
                        // itself
                        // *is* the KDF (mirrors the "KDF" -> PBKDF2 case above for
                        // Rfc2898DeriveBytes),
                        // unlike the ECDiffieHellman derive operations below (see that case's
                        // comment).
                        case "KDF_HKDF" -> Optional.of(new HKDF(detectionLocation));
                        case "KDF_SP800108" -> Optional.of(new KDFCounter(detectionLocation));
                        case "KDF_PASSWORD_DERIVE_BYTES" ->
                                Optional.of(new PBKDF1(detectionLocation));
                        // Instance derive-operations on an already-identified KDF object
                        // (SP800108HmacCounterKdf.DeriveKey, PasswordDeriveBytes.GetBytes/
                        // CryptDeriveKey, and Rfc2898DeriveBytes.GetBytes/CryptDeriveKey — see
                        // DotNetRfc2898DeriveBytes.java): reuses the same generic KeyDerivation
                        // functionality node as the ECDiffieHellman derive operations below (Batch
                        // 3
                        // pattern), captured as a child of the already-typed KDF algorithm node
                        // rather
                        // than folded into it.
                        case "KDF_SP800108_DERIVE_KEY",
                                "KDF_PDB_GET_BYTES",
                                "KDF_PDB_CRYPT_DERIVE_KEY",
                                "KDF_RFC2898_GET_BYTES",
                                "KDF_RFC2898_CRYPT_DERIVE_KEY" ->
                                Optional.of(new KeyDerivation(detectionLocation));
                        // ECDiffieHellman key-derivation operations (DotNetECDiffieHellman.java):
                        // no typed CipherAction.Action fits "derive a key", so each operation is
                        // captured with a generic ValueActionFactory under its own "kind" and
                        // dispatched here (see that class's javadoc for the full rationale).
                        case "ECDH_DERIVE_KEY_MATERIAL",
                                "ECDH_DERIVE_KEY_FROM_HASH",
                                "ECDH_DERIVE_KEY_FROM_HMAC",
                                "ECDH_DERIVE_KEY_TLS" ->
                                Optional.of(new KeyDerivation(detectionLocation));
                        // DeriveRawSecretAgreement returns the raw shared secret with no KDF
                        // post-processing, so it maps to the generic Generate functionality instead
                        // of KeyDerivation (mirroring how GenerateIV is translated in
                        // CSharpCipherContextTranslator).
                        case "ECDH_DERIVE_RAW_SECRET_AGREEMENT" ->
                                Optional.of(new Generate(detectionLocation));
                        // X25519 DeriveRawSecretAgreement (DotNetX25519DiffieHellman.java): same
                        // reasoning as the ECDH case immediately above — raw shared secret, no KDF
                        // post-processing, so it maps to Generate rather than KeyDerivation.
                        case "X25519_DERIVE_RAW_SECRET_AGREEMENT" ->
                                Optional.of(new Generate(detectionLocation));
                        default -> Optional.empty();
                    };
            return algorithm.map(node -> asKeyMaterial(node, detectionContext));
        } else if (value instanceof KeySize<?> keySize) {
            return Optional.of(new KeyLength(keySize.getValue(), detectionLocation));
        } else if (value instanceof IterationCount<?> iterationCount) {
            // From set_IterationCount property setter (PasswordDeriveBytes.IterationCount —
            // DotNetKeyDerivation.java): mirrors the Go module's identical IterationCount ->
            // NumberOfIterations mapping (see GoKeyContextTranslator), the only other place in
            // this codebase that produces an IterationCount value under a KeyContext today.
            return Optional.of(
                    new NumberOfIterations(iterationCount.getValue(), detectionLocation));
        } else if (value instanceof ParameterIdentifier<?> parameterIdentifier
                && "KEM".equals(detectionContext.get("kind").orElse(""))) {
            // ML-KEM parameter set (DotNetMLKem.java): captured from the MLKemAlgorithm argument
            // (e.g. MLKemAlgorithm.MLKem768, resolved to the bare enum member name "MLKem768" — see
            // that class's javadoc). Mapped to the numeric suffix expected by
            // MLKEM(int, DetectionLocation) / ParameterSetIdentifier, matching the
            // "768"/"512"/"1024"
            // values already produced by JcaKemMapper/GoCryptoKEMMapper for the same algorithm.
            return switch (parameterIdentifier.asString()) {
                case "MLKem512" ->
                        Optional.of(new ParameterSetIdentifier("512", detectionLocation));
                case "MLKem768" ->
                        Optional.of(new ParameterSetIdentifier("768", detectionLocation));
                case "MLKem1024" ->
                        Optional.of(new ParameterSetIdentifier("1024", detectionLocation));
                default -> Optional.empty();
            };
        } else if (value instanceof ParameterIdentifier<?> parameterIdentifier
                && "MLDSA".equals(detectionContext.get("kind").orElse(""))) {
            // ML-DSA parameter set (DotNetMLDsa.java): captured from the MLDsaAlgorithm argument
            // (e.g. MLDsaAlgorithm.MLDsa65, resolved to the bare enum member name "MLDsa65"),
            // mapped to the numeric suffix expected by MLDSA(int, DetectionLocation) /
            // ParameterSetIdentifier — mirrors the "KEM" branch above for MLKemAlgorithm.
            return switch (parameterIdentifier.asString()) {
                case "MLDsa44" -> Optional.of(new ParameterSetIdentifier("44", detectionLocation));
                case "MLDsa65" -> Optional.of(new ParameterSetIdentifier("65", detectionLocation));
                case "MLDsa87" -> Optional.of(new ParameterSetIdentifier("87", detectionLocation));
                default -> Optional.empty();
            };
        } else if (value instanceof ParameterIdentifier<?> parameterIdentifier
                && "MLDSA_COMPOSITE".equals(detectionContext.get("kind").orElse(""))) {
            // Composite ML-DSA parameter set (DotNetMLDsa.java): the CompositeMLDsaAlgorithm
            // member name (e.g. "MLDsa44WithECDsaP256") is a compound identifier, not a simple
            // numeric parameter set, so it is captured verbatim rather than parsed — see
            // DotNetMLDsa's class javadoc for why no structured composite/hybrid model is used.
            return Optional.of(
                    new ParameterSetIdentifier(parameterIdentifier.asString(), detectionLocation));
        } else if (value instanceof ParameterIdentifier<?> parameterIdentifier
                && "SLHDSA".equals(detectionContext.get("kind").orElse(""))) {
            // SLH-DSA parameter set (DotNetSlhDsa.java): captured from the SlhDsaAlgorithm
            // argument (e.g. SlhDsaAlgorithm.SlhDsaSha2_128s, resolved to the bare enum member
            // name "SlhDsaSha2_128s"), mapped to the FIPS 205 parameter set suffix (e.g.
            // "SHA2-128s") expected by SPHINCSPlus's String constructor / ParameterSetIdentifier —
            // mirrors the "MLDSA" branch above for MLDsaAlgorithm. All 12 values verified against
            // the official SlhDsaAlgorithm reference page (SHA2 and SHAKE families, each with
            // 128/192/256-bit security levels and s(mall)/f(ast) speed tradeoffs).
            return switch (parameterIdentifier.asString()) {
                case "SlhDsaSha2_128s" ->
                        Optional.of(new ParameterSetIdentifier("SHA2-128s", detectionLocation));
                case "SlhDsaSha2_128f" ->
                        Optional.of(new ParameterSetIdentifier("SHA2-128f", detectionLocation));
                case "SlhDsaSha2_192s" ->
                        Optional.of(new ParameterSetIdentifier("SHA2-192s", detectionLocation));
                case "SlhDsaSha2_192f" ->
                        Optional.of(new ParameterSetIdentifier("SHA2-192f", detectionLocation));
                case "SlhDsaSha2_256s" ->
                        Optional.of(new ParameterSetIdentifier("SHA2-256s", detectionLocation));
                case "SlhDsaSha2_256f" ->
                        Optional.of(new ParameterSetIdentifier("SHA2-256f", detectionLocation));
                case "SlhDsaShake128s" ->
                        Optional.of(new ParameterSetIdentifier("SHAKE-128s", detectionLocation));
                case "SlhDsaShake128f" ->
                        Optional.of(new ParameterSetIdentifier("SHAKE-128f", detectionLocation));
                case "SlhDsaShake192s" ->
                        Optional.of(new ParameterSetIdentifier("SHAKE-192s", detectionLocation));
                case "SlhDsaShake192f" ->
                        Optional.of(new ParameterSetIdentifier("SHAKE-192f", detectionLocation));
                case "SlhDsaShake256s" ->
                        Optional.of(new ParameterSetIdentifier("SHAKE-256s", detectionLocation));
                case "SlhDsaShake256f" ->
                        Optional.of(new ParameterSetIdentifier("SHAKE-256f", detectionLocation));
                default -> Optional.empty();
            };
        } else if (value instanceof KeyAction<?> keyAction) {
            // ML-KEM encapsulate/decapsulate (DotNetMLKem.java): KeyAction.Action already defines
            // ENCAPSULATION/DECAPSULATION (used identically by the Go crypto/mlkem translation in
            // GoKeyContextTranslator), so no new engine or mapper enum value was needed.
            return switch (keyAction.getAction()) {
                case ENCAPSULATION -> Optional.of(new Encapsulate(detectionLocation));
                case DECAPSULATION -> Optional.of(new Decapsulate(detectionLocation));
                default -> Optional.empty();
            };
        } else if (value instanceof Curve<?> curve) {
            // The ECCurve argument of ECDsa.Create / ECDiffieHellman.Create and of their Cng and
            // OpenSsl constructors, resolved to the ECCurve.NamedCurves member name (e.g.
            // "nistP256"), or the friendly name passed to ECCurve.CreateFromFriendlyName.
            String name = curve.asString();
            return Optional.of(
                    switch (name.trim().toUpperCase(Locale.ROOT)) {
                        case "NISTP256",
                                "SECP256R1",
                                "X962P256V1",
                                "ECDSA_P256",
                                "ECDH_P256",
                                "PRIME256V1",
                                "1.2.840.10045.3.1.7" ->
                                new Secp256r1(detectionLocation);
                        default -> new EllipticCurve(name, detectionLocation);
                    });
        } else if (value instanceof SaltSize<?> saltSize) {
            // Salt length of a password-based derivation, captured either from the length of a
            // byte[] salt argument or from an explicit saltSize argument — see
            // DotNetRfc2898DeriveBytes and DotNetKeyDerivation.
            return Optional.of(new SaltLength(saltSize.getValue(), detectionLocation));
        } else if (value instanceof Algorithm<?>
                && "PBE".equals(detectionContext.get("kind").orElse(""))) {
            // PbeParameters (DotNetPbeParameters): the cipher is the root and picks the scheme, the
            // hash is its child. The two spellings never overlap.
            return DotNetPbeEncryptionNames.parse(value.asString(), detectionLocation)
                    .or(() ->
                            DotNetHashAlgorithmNames.parseAsNode(
                                    value.asString(), detectionLocation));
        } else if (value instanceof Algorithm<?>
                && isKeyDerivationKind(detectionContext.get("kind").orElse(""))) {
            // The HashAlgorithmName parameter of a key derivation function: the pseudo-random
            // function of PBKDF2, the extract/expand hash of HKDF, or the PRF of
            // SP800108HmacCounterKdf. Guarded by the rule's "kind" so it precedes the general
            // Algorithm branch below, which resolves a *provider* name string
            // (AsymmetricAlgorithm.Create) and would otherwise consume the hash name.
            return DotNetHashAlgorithmNames.parseAsNode(value.asString(), detectionLocation);
        } else if (value instanceof Algorithm<?>) {
            // AsymmetricAlgorithm.Create(string) — string table verified against the official API
            // reference (learn.microsoft.com), see DotNetAlgorithmFactory javadoc. Unlike the
            // ValueAction branch above (dispatched by a fixed per-rule "kind" property), a single
            // AsymmetricAlgorithm.Create(string) call site can produce any of RSA/DSA/ECDSA/ECDH,
            // so the concrete algorithm here is resolved purely from the captured runtime string.
            return switch (value.asString().toUpperCase().trim()) {
                case "RSA", "SYSTEM.SECURITY.CRYPTOGRAPHY.RSA" ->
                        Optional.of(new RSA(detectionLocation));
                case "DSA", "SYSTEM.SECURITY.CRYPTOGRAPHY.DSA" ->
                        Optional.of(new DSA(detectionLocation));
                case "ECDSA", "ECDSACNG", "SYSTEM.SECURITY.CRYPTOGRAPHY.ECDSACNG" ->
                        Optional.of(new ECDSA(detectionLocation));
                case "ECDH",
                        "ECDIFFIEHELLMAN",
                        "ECDIFFIEHELLMANCNG",
                        "SYSTEM.SECURITY.CRYPTOGRAPHY.ECDIFFIEHELLMANCNG" ->
                        Optional.of(new ECDH(detectionLocation));
                // CngAlgorithm static properties, as passed to CngKey.Create(CngAlgorithm) — see
                // DotNetCngKey. The curve-specific spellings state the curve as unambiguously as
                // ECCurve.NamedCurves.nistP384 does, so the curve is attached as well.
                case "ECDSAP256" ->
                        Optional.of(new ECDSA(new Secp256r1(detectionLocation), detectionLocation));
                case "ECDSAP384" ->
                        Optional.of(
                                new ECDSA(
                                        new EllipticCurve("nistP384", detectionLocation),
                                        detectionLocation));
                case "ECDSAP521" ->
                        Optional.of(
                                new ECDSA(
                                        new EllipticCurve("nistP521", detectionLocation),
                                        detectionLocation));
                case "ECDIFFIEHELLMANP256" ->
                        Optional.of(new ECDH(new Secp256r1(detectionLocation)));
                case "ECDIFFIEHELLMANP384" ->
                        Optional.of(new ECDH(new EllipticCurve("nistP384", detectionLocation)));
                case "ECDIFFIEHELLMANP521" ->
                        Optional.of(new ECDH(new EllipticCurve("nistP521", detectionLocation)));
                // System.Security.Cryptography.AsymmetricAlgorithm has no concrete algorithm of
                // its own per the official reference table — intentionally left unresolved.
                default -> Optional.empty();
            };
        }

        return Optional.empty();
    }

    /**
     * Whether a rule "kind" denotes a key derivation function, i.e. one whose {@code
     * HashAlgorithmName} parameter names the derivation's pseudo-random function rather than a
     * provider or a signature digest. This covers the PBKDF2, PBKDF1, HKDF and SP800-108 rules as
     * well as the two ECDH derive methods that take a hash.
     */
    private static boolean isKeyDerivationKind(@Nonnull String kind) {
        return switch (kind) {
            case "KDF",
                    "KDF_HKDF",
                    "KDF_SP800108",
                    "KDF_PASSWORD_DERIVE_BYTES",
                    "KDF_SP800108_DERIVE_KEY",
                    "KDF_PDB_GET_BYTES",
                    "KDF_PDB_CRYPT_DERIVE_KEY",
                    "KDF_RFC2898_GET_BYTES",
                    "KDF_RFC2898_CRYPT_DERIVE_KEY",
                    "ECDH_DERIVE_KEY_FROM_HASH",
                    "ECDH_DERIVE_KEY_FROM_HMAC" ->
                    true;
            default -> false;
        };
    }

    /**
     * Wraps an algorithm in the key node its detection context asks for.
     *
     * <p>A key node is only ever produced where the detected expression <em>yields a key</em>, and
     * only where the source itself says which kind of key: {@code cert.GetRSAPrivateKey()} returns
     * the private key and says so in its name, {@code HKDF.DeriveKey(...)} returns derived secret
     * key material. Those are the sites whose rules carry a {@link PrivateKeyContext}, {@link
     * PublicKeyContext} or {@link SecretKeyContext}; every other rule keeps the plain {@link
     * com.ibm.engine.model.context.KeyContext} and is returned unchanged here.
     *
     * <p>Deliberately <em>not</em> given a key kind, because the source does not state one:
     *
     * <ul>
     *   <li>{@code RSA.Create()} / {@code ECDsa.Create()} — these hold a key <em>pair</em>, not a
     *       single key, so neither "private" nor "public" is the truth.
     *   <li>{@code ImportParameters(RSAParameters)} — the struct carries the private components (D,
     *       P, Q) only when it was filled with them, which is not decidable from the syntax.
     *   <li>{@code ImportFromPem(...)} / {@code FromXmlString(...)} — the PEM label or XML content
     *       decides at run time whether this is a private or a public key.
     *   <li>{@code CngKey.Open(...)} — a handle into the key store, of unstated kind.
     * </ul>
     *
     * <p>{@link SecretKeyContext} is supported here but no .NET rule uses it yet, and that is a
     * measured decision rather than an omission. The obvious candidates are the KDF calls that
     * return key material ({@code HKDF.DeriveKey}, {@code Rfc2898DeriveBytes.Pbkdf2}), which is
     * where JCA puts it via {@code SecretKeyFactory.generateSecret}. In JCA the algorithm's own
     * properties arrive through a depending rule on the key-spec parameter and so attach to the
     * algorithm; the .NET rules take hash, salt and iteration count as parameters of the root rule
     * itself, so those children attach to whatever the root node is. Wrapping therefore moves the
     * digest and the salt off the algorithm and turns {@code HKDF-SHA-256} back into a bare {@code
     * HKDF} — a loss of exactly the detail these rules exist to capture. Symmetric keys need no
     * rule of their own either: {@code SecretKeyEnricher} already promotes any {@link Key} holding
     * a block cipher or an AEAD to a {@link SecretKey}, so a future rule that genuinely yields a
     * symmetric key object gets one for free.
     *
     * <p>The wrapper is applied to algorithms only. Several {@code kind} values translate to a
     * {@link com.ibm.mapper.model.functionality.Functionality} node that belongs under an
     * already-typed algorithm — {@code Rfc2898DeriveBytes.GetBytes} is one — and wrapping such a
     * child in a key would misplace it.
     *
     * <p>A bare {@link Key} is never produced: {@code RelatedCryptoMaterialComponentBuilder} maps
     * it to CycloneDX {@code secret-key}, which would mislabel an asymmetric key as symmetric key
     * material.
     */
    @Nonnull
    private static INode asKeyMaterial(
            @Nonnull INode node, @Nonnull DetectionContext detectionContext) {
        if (!(node instanceof IAlgorithm algorithm)) {
            return node;
        }
        if (detectionContext.is(PrivateKeyContext.class)) {
            return new PrivateKey(new Key(algorithm));
        }
        if (detectionContext.is(PublicKeyContext.class)) {
            return new PublicKey(new Key(algorithm));
        }
        if (detectionContext.is(SecretKeyContext.class)) {
            return new SecretKey(new Key(algorithm));
        }
        return node;
    }
}

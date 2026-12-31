/*
 * Sonar Cryptography Plugin
 * Copyright (C) 2026 PQCA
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
package com.ibm.plugin.rules.detection.gocrypto;

import com.ibm.engine.model.Size;
import com.ibm.engine.model.context.KeyContext;
import com.ibm.engine.model.factory.KeySizeFactory;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.RuleSets;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.engine.rule.version.LibraryVersions;
import java.util.List;
import java.util.Map;
import javax.annotation.Nonnull;
import org.sonar.plugins.go.api.Tree;

/**
 * Report certificates and keys handled by {@code crypto/x509}. The encoded bytes are not decoded,
 * so only what the call itself shows is recorded. Certificate requests are not reported.
 */
@SuppressWarnings("java:S1192")
@LibraryVersions(library = "go", platform = true, note = "every release")
public final class GoCryptoX509 extends DetectionRuleSet<Tree> {

    // Producers of the public key that CreateCertificate certifies.
    // rsa.GenerateKey(random io.Reader, bits int) (*PrivateKey, error)
    private static final IDetectionRule<Tree> RSA_SUBJECT_KEY =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("crypto/rsa")
                    .forMethods("GenerateKey")
                    .shouldBeDetectedAs(new ValueActionFactory<>("GenerateKey"))
                    .withMethodParameter("*")
                    .withMethodParameter("*")
                    .shouldBeDetectedAs(new KeySizeFactory<>(Size.UnitType.BIT))
                    .asChildOfParameterWithId(-1)
                    .buildForContext(
                            new KeyContext(
                                    Map.of(
                                            "kind", "X509",
                                            "asset", "SUBJECT_KEY",
                                            "algorithm", "RSA")))
                    .withoutDependingDetectionRules();

    // ecdsa.GenerateKey(c elliptic.Curve, rand io.Reader) (*PrivateKey, error)
    private static final IDetectionRule<Tree> ECDSA_SUBJECT_KEY =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("crypto/ecdsa")
                    .forMethods("GenerateKey")
                    .shouldBeDetectedAs(new ValueActionFactory<>("GenerateKey"))
                    .withMethodParameter("*")
                    .addDependingDetectionRules(RuleSets.rulesOf(GoCryptoElliptic.class))
                    .withMethodParameter("*")
                    .buildForContext(
                            new KeyContext(
                                    Map.of(
                                            "kind", "X509",
                                            "asset", "SUBJECT_KEY",
                                            "algorithm", "ECDSA")))
                    .withoutDependingDetectionRules();

    // ed25519.GenerateKey(rand io.Reader) (PublicKey, PrivateKey, error)
    private static final IDetectionRule<Tree> ED25519_SUBJECT_KEY =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("crypto/ed25519")
                    .forMethods("GenerateKey")
                    .shouldBeDetectedAs(new ValueActionFactory<>("GenerateKey"))
                    .withMethodParameter("*")
                    .buildForContext(
                            new KeyContext(
                                    Map.of(
                                            "kind", "X509",
                                            "asset", "SUBJECT_KEY",
                                            "algorithm", "Ed25519")))
                    .withoutDependingDetectionRules();

    // ed25519.NewKeyFromSeed(seed []byte) PrivateKey
    private static final IDetectionRule<Tree> ED25519_SEED_SUBJECT_KEY =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("crypto/ed25519")
                    .forMethods("NewKeyFromSeed")
                    .shouldBeDetectedAs(new ValueActionFactory<>("NewKeyFromSeed"))
                    .withMethodParameter("*")
                    .buildForContext(
                            new KeyContext(
                                    Map.of(
                                            "kind", "X509",
                                            "asset", "SUBJECT_KEY",
                                            "algorithm", "Ed25519")))
                    .withoutDependingDetectionRules();

    private static final List<IDetectionRule<Tree>> SUBJECT_KEYS =
            List.of(
                    RSA_SUBJECT_KEY,
                    ECDSA_SUBJECT_KEY,
                    ED25519_SUBJECT_KEY,
                    ED25519_SEED_SUBJECT_KEY);

    // Producers that identify the algorithm of a key passed to a format-neutral Marshal call.
    private static final List<IDetectionRule<Tree>> KEY_GENERATORS =
            List.of(
                    GoCryptoRSA.GENERATE_KEY,
                    GoCryptoECDSA.GENERATE_KEY,
                    GoCryptoEd25519.GENERATE_KEY,
                    GoCryptoEd25519.NEW_KEY_FROM_SEED);

    // x509.ParseCertificate(der []byte) (*Certificate, error)
    private static final IDetectionRule<Tree> PARSE_CERTIFICATE =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("crypto/x509")
                    .forMethods("ParseCertificate")
                    .shouldBeDetectedAs(new ValueActionFactory<>("ParseCertificate"))
                    .withMethodParameter("*")
                    .buildForContext(new KeyContext(Map.of("kind", "X509", "asset", "CERTIFICATE")))
                    .withoutDependingDetectionRules();

    // x509.ParseCertificates(der []byte) ([]*Certificate, error)
    private static final IDetectionRule<Tree> PARSE_CERTIFICATES =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("crypto/x509")
                    .forMethods("ParseCertificates")
                    .shouldBeDetectedAs(new ValueActionFactory<>("ParseCertificates"))
                    .withMethodParameter("*")
                    .buildForContext(new KeyContext(Map.of("kind", "X509", "asset", "CERTIFICATE")))
                    .withoutDependingDetectionRules();

    // x509.CreateCertificate(rand io.Reader, template, parent *Certificate, pub, priv any)
    // ([]byte, error)
    private static final IDetectionRule<Tree> CREATE_CERTIFICATE =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("crypto/x509")
                    .forMethods("CreateCertificate")
                    .shouldBeDetectedAs(new ValueActionFactory<>("CreateCertificate"))
                    .withMethodParameter("*")
                    .withMethodParameter("*")
                    .withMethodParameter("*")
                    .withMethodParameter("*")
                    .addDependingDetectionRules(SUBJECT_KEYS)
                    .withMethodParameter("*")
                    .buildForContext(new KeyContext(Map.of("kind", "X509", "asset", "CERTIFICATE")))
                    .withoutDependingDetectionRules();

    // x509.ParsePKIXPublicKey(derBytes []byte) (pub any, err error)
    private static final IDetectionRule<Tree> PARSE_PKIX_PUBLIC_KEY =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("crypto/x509")
                    .forMethods("ParsePKIXPublicKey")
                    .shouldBeDetectedAs(new ValueActionFactory<>("ParsePKIXPublicKey"))
                    .withMethodParameter("*")
                    .buildForContext(
                            new KeyContext(
                                    Map.of(
                                            "kind", "X509",
                                            "asset", "PUBLIC_KEY",
                                            "format", "PKIX")))
                    .withoutDependingDetectionRules();

    // x509.MarshalPKIXPublicKey(pub any) ([]byte, error)
    private static final IDetectionRule<Tree> MARSHAL_PKIX_PUBLIC_KEY =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("crypto/x509")
                    .forMethods("MarshalPKIXPublicKey")
                    .shouldBeDetectedAs(new ValueActionFactory<>("MarshalPKIXPublicKey"))
                    .withMethodParameter("*")
                    .addDependingDetectionRules(KEY_GENERATORS)
                    .buildForContext(
                            new KeyContext(
                                    Map.of(
                                            "kind", "X509",
                                            "asset", "PUBLIC_KEY",
                                            "format", "PKIX")))
                    .withoutDependingDetectionRules();

    // x509.ParsePKCS1PublicKey(der []byte) (*rsa.PublicKey, error)
    private static final IDetectionRule<Tree> PARSE_PKCS1_PUBLIC_KEY =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("crypto/x509")
                    .forMethods("ParsePKCS1PublicKey")
                    .shouldBeDetectedAs(new ValueActionFactory<>("ParsePKCS1PublicKey"))
                    .withMethodParameter("*")
                    .buildForContext(
                            new KeyContext(
                                    Map.of(
                                            "kind", "X509",
                                            "asset", "PUBLIC_KEY",
                                            "format", "PKCS#1",
                                            "algorithm", "RSA")))
                    .withoutDependingDetectionRules();

    // x509.MarshalPKCS1PublicKey(key *rsa.PublicKey) []byte
    private static final IDetectionRule<Tree> MARSHAL_PKCS1_PUBLIC_KEY =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("crypto/x509")
                    .forMethods("MarshalPKCS1PublicKey")
                    .shouldBeDetectedAs(new ValueActionFactory<>("MarshalPKCS1PublicKey"))
                    .withMethodParameter("*")
                    .buildForContext(
                            new KeyContext(
                                    Map.of(
                                            "kind", "X509",
                                            "asset", "PUBLIC_KEY",
                                            "format", "PKCS#1",
                                            "algorithm", "RSA")))
                    .withoutDependingDetectionRules();

    // x509.ParsePKCS1PrivateKey(der []byte) (*rsa.PrivateKey, error)
    private static final IDetectionRule<Tree> PARSE_PKCS1_PRIVATE_KEY =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("crypto/x509")
                    .forMethods("ParsePKCS1PrivateKey")
                    .shouldBeDetectedAs(new ValueActionFactory<>("ParsePKCS1PrivateKey"))
                    .withMethodParameter("*")
                    .buildForContext(
                            new KeyContext(
                                    Map.of(
                                            "kind", "X509",
                                            "asset", "PRIVATE_KEY",
                                            "format", "PKCS#1",
                                            "algorithm", "RSA")))
                    .withoutDependingDetectionRules();

    // x509.MarshalPKCS1PrivateKey(key *rsa.PrivateKey) []byte
    private static final IDetectionRule<Tree> MARSHAL_PKCS1_PRIVATE_KEY =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("crypto/x509")
                    .forMethods("MarshalPKCS1PrivateKey")
                    .shouldBeDetectedAs(new ValueActionFactory<>("MarshalPKCS1PrivateKey"))
                    .withMethodParameter("*")
                    .buildForContext(
                            new KeyContext(
                                    Map.of(
                                            "kind", "X509",
                                            "asset", "PRIVATE_KEY",
                                            "format", "PKCS#1",
                                            "algorithm", "RSA")))
                    .withoutDependingDetectionRules();

    // x509.ParsePKCS8PrivateKey(der []byte) (key any, err error)
    private static final IDetectionRule<Tree> PARSE_PKCS8_PRIVATE_KEY =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("crypto/x509")
                    .forMethods("ParsePKCS8PrivateKey")
                    .shouldBeDetectedAs(new ValueActionFactory<>("ParsePKCS8PrivateKey"))
                    .withMethodParameter("*")
                    .buildForContext(
                            new KeyContext(
                                    Map.of(
                                            "kind", "X509",
                                            "asset", "PRIVATE_KEY",
                                            "format", "PKCS#8")))
                    .withoutDependingDetectionRules();

    // x509.MarshalPKCS8PrivateKey(key any) ([]byte, error)
    private static final IDetectionRule<Tree> MARSHAL_PKCS8_PRIVATE_KEY =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("crypto/x509")
                    .forMethods("MarshalPKCS8PrivateKey")
                    .shouldBeDetectedAs(new ValueActionFactory<>("MarshalPKCS8PrivateKey"))
                    .withMethodParameter("*")
                    .addDependingDetectionRules(KEY_GENERATORS)
                    .buildForContext(
                            new KeyContext(
                                    Map.of(
                                            "kind", "X509",
                                            "asset", "PRIVATE_KEY",
                                            "format", "PKCS#8")))
                    .withoutDependingDetectionRules();

    // x509.ParseECPrivateKey(der []byte) (*ecdsa.PrivateKey, error)
    private static final IDetectionRule<Tree> PARSE_EC_PRIVATE_KEY =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("crypto/x509")
                    .forMethods("ParseECPrivateKey")
                    .shouldBeDetectedAs(new ValueActionFactory<>("ParseECPrivateKey"))
                    .withMethodParameter("*")
                    .buildForContext(
                            new KeyContext(
                                    Map.of(
                                            "kind", "X509",
                                            "asset", "PRIVATE_KEY",
                                            "format", "SEC 1",
                                            "algorithm", "ECDSA")))
                    .withoutDependingDetectionRules();

    // x509.MarshalECPrivateKey(key *ecdsa.PrivateKey) ([]byte, error)
    private static final IDetectionRule<Tree> MARSHAL_EC_PRIVATE_KEY =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("crypto/x509")
                    .forMethods("MarshalECPrivateKey")
                    .shouldBeDetectedAs(new ValueActionFactory<>("MarshalECPrivateKey"))
                    .withMethodParameter("*")
                    .buildForContext(
                            new KeyContext(
                                    Map.of(
                                            "kind", "X509",
                                            "asset", "PRIVATE_KEY",
                                            "format", "SEC 1",
                                            "algorithm", "ECDSA")))
                    .withoutDependingDetectionRules();

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return List.of(
                PARSE_CERTIFICATE,
                PARSE_CERTIFICATES,
                CREATE_CERTIFICATE,
                PARSE_PKIX_PUBLIC_KEY,
                MARSHAL_PKIX_PUBLIC_KEY,
                PARSE_PKCS1_PUBLIC_KEY,
                MARSHAL_PKCS1_PUBLIC_KEY,
                PARSE_PKCS1_PRIVATE_KEY,
                MARSHAL_PKCS1_PRIVATE_KEY,
                PARSE_PKCS8_PRIVATE_KEY,
                MARSHAL_PKCS8_PRIVATE_KEY,
                PARSE_EC_PRIVATE_KEY,
                MARSHAL_EC_PRIVATE_KEY);
    }
}

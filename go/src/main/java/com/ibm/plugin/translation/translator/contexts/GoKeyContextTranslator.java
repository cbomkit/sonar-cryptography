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

import com.ibm.engine.model.AlgorithmParameter;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.IterationCount;
import com.ibm.engine.model.KeyAction;
import com.ibm.engine.model.KeySize;
import com.ibm.engine.model.SaltSize;
import com.ibm.engine.model.ValueAction;
import com.ibm.engine.model.context.DetectionContext;
import com.ibm.mapper.IContextTranslation;
import com.ibm.mapper.mapper.gocrypto.GoCryptoCurveMapper;
import com.ibm.mapper.mapper.gocrypto.GoCryptoDSAParameterMapper;
import com.ibm.mapper.mapper.gocrypto.GoCryptoKEMMapper;
import com.ibm.mapper.mapper.gocrypto.GoCryptoKeyDerivationFunctionMapper;
import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.Certificate;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.NumberOfIterations;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.model.PublicKey;
import com.ibm.mapper.model.PublicKeyEncryption;
import com.ibm.mapper.model.SaltLength;
import com.ibm.mapper.model.algorithms.DSA;
import com.ibm.mapper.model.algorithms.ECDH;
import com.ibm.mapper.model.algorithms.ECDSA;
import com.ibm.mapper.model.algorithms.Ed25519;
import com.ibm.mapper.model.algorithms.RSA;
import com.ibm.mapper.model.algorithms.X25519;
import com.ibm.mapper.model.curves.Curve25519;
import com.ibm.mapper.model.functionality.Decapsulate;
import com.ibm.mapper.model.functionality.Encapsulate;
import com.ibm.mapper.model.functionality.Generate;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Optional;
import javax.annotation.Nonnull;
import org.sonar.plugins.go.api.Tree;

/**
 * Translator for Go Key contexts.
 *
 * <p>Translates detected key-related values to their corresponding mapper model classes.
 */
public final class GoKeyContextTranslator implements IContextTranslation<Tree> {

    @Override
    public @Nonnull Optional<INode> translate(
            @Nonnull IValue<Tree> value,
            @Nonnull DetectionContext detectionContext,
            @Nonnull DetectionLocation detectionLocation) {
        if (value instanceof ValueAction<Tree>) {
            final GoCryptoCurveMapper curveMapper = new GoCryptoCurveMapper();

            String kind = detectionContext.get("kind").orElse("");
            switch (kind) {
                case "X509":
                    return translateX509(detectionContext, detectionLocation);
                case "RSA":
                    return Optional.of(new RSA(PublicKeyEncryption.class, detectionLocation));
                case "ECDSA":
                    return Optional.of(new ECDSA(detectionLocation));
                case "Ed25519":
                    return Optional.of(new Ed25519(detectionLocation));
                case "DSA":
                    return Optional.of(new DSA(detectionLocation));
                case "ECDH":
                    if ("ECDH".equals(value.asString())) {
                        return Optional.of(new ECDH(detectionLocation));
                    }
                    return curveMapper
                            .parse(value.asString(), detectionLocation)
                            .map(curve ->
                                    curve instanceof Curve25519
                                            ? new X25519(detectionLocation)
                                            : new ECDH(curve));
                case "EC":
                    return curveMapper.parse(value.asString(), detectionLocation).map(f -> f);
                case "KDF":
                    final GoCryptoKeyDerivationFunctionMapper kdfMapper =
                            new GoCryptoKeyDerivationFunctionMapper();
                    return kdfMapper.parse(value.asString(), detectionLocation).map(n -> n);
                case "KEM":
                    final GoCryptoKEMMapper kemMapper = new GoCryptoKEMMapper();
                    return kemMapper.parse(value.asString(), detectionLocation).map(n -> n);
                default:
                    return Optional.empty();
            }
        } else if (value instanceof KeySize<Tree> keySize) {
            return Optional.of(new KeyLength(keySize.getValue(), detectionLocation));
        } else if (value instanceof KeyAction<Tree> keyAction) {
            switch (keyAction.getAction()) {
                case PRIVATE_KEY_GENERATION, PUBLIC_KEY_GENERATION, SECRET_KEY_GENERATION:
                    return Optional.of(new Generate(detectionLocation));
                case ENCAPSULATION:
                    return Optional.of(new Encapsulate(detectionLocation));
                case DECAPSULATION:
                    return Optional.of(new Decapsulate(detectionLocation));
                default:
                    return Optional.empty();
            }
        } else if (value instanceof AlgorithmParameter<Tree> algorithmParameter) {
            switch (algorithmParameter.getKind()) {
                case DSA_L_AND_N:
                    final GoCryptoDSAParameterMapper dsaParameterMapper =
                            new GoCryptoDSAParameterMapper();
                    return dsaParameterMapper
                            .parse(algorithmParameter.asString(), detectionLocation)
                            .map(n -> n);
                default:
                    return Optional.empty();
            }
        } else if (value instanceof SaltSize<Tree> saltSize) {
            return Optional.of(new SaltLength(saltSize.getValue(), detectionLocation));
        } else if (value instanceof IterationCount<Tree> iterationCount) {
            return Optional.of(
                    new NumberOfIterations(iterationCount.getValue(), detectionLocation));
        }
        return Optional.empty();
    }

    /** A certificate or key of {@code crypto/x509}, holding only what the call shows. */
    @Nonnull
    private Optional<INode> translateX509(
            @Nonnull DetectionContext context, @Nonnull DetectionLocation location) {
        final Algorithm algorithm =
                switch (context.get("algorithm").orElse("")) {
                    case "RSA" -> new RSA(PublicKeyEncryption.class, location);
                    case "ECDSA" -> new ECDSA(location);
                    case "Ed25519" -> new Ed25519(location);
                    default -> null;
                };
        final String format = context.get("format").orElse(null);
        return switch (context.get("asset").orElse("")) {
            case "CERTIFICATE" ->
                    Optional.of(Certificate.builder(location).certificateFormat("X.509").build());
            case "PUBLIC_KEY", "SUBJECT_KEY" ->
                    Optional.of(new PublicKey(location, format, algorithm));
            case "PRIVATE_KEY" -> Optional.of(new PrivateKey(location, format, algorithm));
            default -> Optional.empty();
        };
    }
}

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

import com.ibm.engine.model.Algorithm;
import com.ibm.engine.model.AlgorithmParameter;
import com.ibm.engine.model.Curve;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.KeyAction;
import com.ibm.engine.model.KeySize;
import com.ibm.engine.model.OperationMode;
import com.ibm.engine.model.ParameterIdentifier;
import com.ibm.engine.model.SaltSize;
import com.ibm.engine.model.ValueAction;
import com.ibm.engine.model.context.DetectionContext;
import com.ibm.engine.model.context.PrivateKeyContext;
import com.ibm.engine.model.context.PublicKeyContext;
import com.ibm.engine.model.context.SecretKeyContext;
import com.ibm.mapper.mapper.bc.BcAgreementMapper;
import com.ibm.mapper.mapper.bc.BcDerivationFunctionMapper;
import com.ibm.mapper.mapper.bc.BcKemMapper;
import com.ibm.mapper.mapper.bc.BcKeyPairGeneratorMapper;
import com.ibm.mapper.mapper.bc.BcOperationModeKDFMapper;
import com.ibm.mapper.mapper.bc.BcParameterMapper;
import com.ibm.mapper.mapper.bc.BcPasswordHashMapper;
import com.ibm.mapper.mapper.jca.JcaAlgorithmMapper;
import com.ibm.mapper.mapper.jca.JcaCurveMapper;
import com.ibm.mapper.mapper.jca.JcaKemMapper;
import com.ibm.mapper.model.IAlgorithm;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Key;
import com.ibm.mapper.model.KeyDerivationFunction;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.ParameterSetIdentifier;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.model.PublicKey;
import com.ibm.mapper.model.SaltLength;
import com.ibm.mapper.model.SecretKey;
import com.ibm.mapper.model.algorithms.MLKEM;
import com.ibm.mapper.model.functionality.Decapsulate;
import com.ibm.mapper.model.functionality.Encapsulate;
import com.ibm.mapper.model.functionality.KeyDerivation;
import com.ibm.mapper.model.functionality.KeyGeneration;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Optional;
import javax.annotation.Nonnull;
import org.sonar.plugins.java.api.tree.Tree;

public final class JavaKeyContextTranslator extends JavaAbstractLibraryTranslator {

    @Override
    protected @Nonnull Optional<INode> translateJCA(
            @Nonnull IValue<Tree> value,
            @Nonnull DetectionContext detectionContext,
            @Nonnull DetectionLocation detectionLocation) {
        if (value instanceof Algorithm<Tree> algorithm
                && "KEM".equals(detectionContext.get("kind").orElse(null))) {
            // KEM.getInstance("ML-KEM") takes its parameter set from the key, so the bare
            // name gets no parameter set instead of JcaKemMapper's default of 768.
            if ("ML-KEM".equalsIgnoreCase(algorithm.asString().trim())) {
                return Optional.of(new MLKEM(detectionLocation));
            }
            return new JcaKemMapper().parse(algorithm.asString(), detectionLocation).map(n -> n);
        } else if (value instanceof Algorithm<Tree> algorithm) {
            JcaAlgorithmMapper jcaAlgorithmMapper = new JcaAlgorithmMapper();
            return jcaAlgorithmMapper
                    .parse(algorithm.asString(), detectionLocation)
                    .map(algo -> {
                        // Add appropriate functionality based on algorithm type
                        if (algo instanceof KeyDerivationFunction) {
                            algo.put(new KeyDerivation(detectionLocation));
                        } else {
                            algo.put(new KeyGeneration(detectionLocation));
                        }
                        // put key
                        final Key key = new Key((IAlgorithm) algo);
                        if (detectionContext.is(PrivateKeyContext.class)) {
                            return new PrivateKey(key);
                        } else if (detectionContext.is(PublicKeyContext.class)) {
                            return new PublicKey(key);
                        } else if (detectionContext.is(SecretKeyContext.class)) {
                            return new SecretKey(key);
                        }
                        return key;
                    });
        } else if (value instanceof KeySize<Tree> keySize) {
            final KeyLength keyLength = new KeyLength(keySize.getValue(), detectionLocation);
            return Optional.of(keyLength);
        } else if (value instanceof Curve<Tree> curve) {
            final JcaCurveMapper jcaCurveMapper = new JcaCurveMapper();
            return jcaCurveMapper
                    .parse(curve.asString(), detectionLocation)
                    .map(algo -> {
                        // key gen
                        algo.put(new KeyGeneration(detectionLocation));
                        return algo;
                    });
        } else if (value instanceof KeyAction<Tree> keyAction) {
            return switch (keyAction.getAction()) {
                case PRIVATE_KEY_GENERATION ->
                        Optional.of(
                                new KeyGeneration(
                                        KeyGeneration.Specification.PRIVATE_KEY,
                                        detectionLocation));
                case PUBLIC_KEY_GENERATION ->
                        Optional.of(
                                new KeyGeneration(
                                        KeyGeneration.Specification.PUBLIC_KEY, detectionLocation));
                case SECRET_KEY_GENERATION ->
                        Optional.of(
                                new KeyGeneration(
                                        KeyGeneration.Specification.SECRET_KEY, detectionLocation));
                case ENCAPSULATION -> Optional.of(new Encapsulate(detectionLocation));
                case DECAPSULATION -> Optional.of(new Decapsulate(detectionLocation));
                default -> Optional.empty();
            };
        }
        return Optional.empty();
    }

    @Override
    protected @Nonnull Optional<INode> translateBC(
            @Nonnull IValue<Tree> value,
            @Nonnull DetectionContext detectionContext,
            @Nonnull DetectionLocation detectionLocation) {
        if (value instanceof ValueAction<Tree> valueAction) {
            String kind = detectionContext.get("kind").orElse("");
            switch (kind) {
                case "DH":
                    BcAgreementMapper bcAgreementMapper = new BcAgreementMapper();
                    return bcAgreementMapper
                            .parse(valueAction.asString(), detectionLocation)
                            .map(f -> f);
                case "KDF":
                    BcDerivationFunctionMapper bcDerivationFunctionMapper =
                            new BcDerivationFunctionMapper();
                    return bcDerivationFunctionMapper
                            .parse(valueAction.asString(), detectionLocation)
                            .map(f -> f);
                case "KEM":
                    BcKemMapper bcKEMMapper = new BcKemMapper();
                    return bcKEMMapper.parse(valueAction.asString(), detectionLocation).map(f -> f);
                case "KEY_PAIR_GENERATOR":
                    BcKeyPairGeneratorMapper bcKeyPairGeneratorMapper =
                            new BcKeyPairGeneratorMapper();
                    return bcKeyPairGeneratorMapper
                            .parse(valueAction.asString(), detectionLocation)
                            .map(algorithm -> {
                                final INode node = algorithm;
                                node.put(new KeyGeneration(detectionLocation));
                                return node;
                            });
                case "PASSWORD_HASH", "ARGON2":
                    BcPasswordHashMapper bcPasswordHashMapper = new BcPasswordHashMapper();
                    return bcPasswordHashMapper
                            .parse(valueAction.asString(), detectionLocation)
                            .map(f -> f);
                default:
                    return Optional.empty();
            }
        } else if (value instanceof KeySize<Tree> keySize) {
            KeyLength keyLength = new KeyLength(keySize.getValue(), detectionLocation);
            return Optional.of(keyLength);
        } else if (value instanceof SaltSize<Tree> saltSize) {
            return Optional.of(new SaltLength(saltSize.getValue(), detectionLocation));
        } else if (value instanceof ParameterIdentifier<Tree> parameterIdentifier) {
            return translatePasswordHashParameter(
                    parameterIdentifier, detectionContext, detectionLocation);
        } else if (value instanceof OperationMode<Tree> operationMode) {
            final BcOperationModeKDFMapper bcOperationModeKDFMapper =
                    new BcOperationModeKDFMapper();
            return bcOperationModeKDFMapper
                    .parse(operationMode.asString(), detectionLocation)
                    .map(f -> f);
        } else if (value instanceof AlgorithmParameter<Tree> algorithmParameter) {
            final BcParameterMapper bcParameterMapper = new BcParameterMapper();
            return bcParameterMapper
                    .parse(algorithmParameter.asString(), detectionLocation)
                    .map(f -> f);
        }
        return Optional.empty();
    }

    /**
     * Translates the parameter of a password hash: the type constant of {@code
     * Argon2Parameters.Builder}, which names the Argon2 variant, or the cost of a bcrypt call.
     */
    @Nonnull
    private static Optional<INode> translatePasswordHashParameter(
            @Nonnull ParameterIdentifier<Tree> parameterIdentifier,
            @Nonnull DetectionContext detectionContext,
            @Nonnull DetectionLocation detectionLocation) {
        return switch (detectionContext.get("kind").orElse("")) {
            case "ARGON2" ->
                    BcPasswordHashMapper.mapArgon2Variant(parameterIdentifier.asString())
                            .map(variant -> new ParameterSetIdentifier(variant, detectionLocation));
            case "PASSWORD_HASH" ->
                    Optional.of(
                            new ParameterSetIdentifier(
                                    parameterIdentifier.asString(), detectionLocation));
            default -> Optional.empty();
        };
    }
}

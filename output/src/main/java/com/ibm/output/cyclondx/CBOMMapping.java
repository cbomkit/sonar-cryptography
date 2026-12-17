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
package com.ibm.output.cyclondx;

import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.DigestSize;
import com.ibm.mapper.model.EllipticCurve;
import com.ibm.mapper.model.ILocatedNode;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.Mode;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.Padding;
import com.ibm.mapper.model.ParameterSetIdentifier;
import com.ibm.mapper.model.Protocol;
import com.ibm.mapper.model.collections.CipherSuiteCollection;
import com.ibm.mapper.model.functionality.Decapsulate;
import com.ibm.mapper.model.functionality.Decrypt;
import com.ibm.mapper.model.functionality.Digest;
import com.ibm.mapper.model.functionality.Encapsulate;
import com.ibm.mapper.model.functionality.Encrypt;
import com.ibm.mapper.model.functionality.Generate;
import com.ibm.mapper.model.functionality.KeyDerivation;
import com.ibm.mapper.model.functionality.KeyGeneration;
import com.ibm.mapper.model.functionality.Sign;
import com.ibm.mapper.model.functionality.Tag;
import com.ibm.mapper.model.functionality.Verify;
import com.ibm.mapper.model.padding.OAEP;
import com.ibm.output.cyclondx.builder.AlgorithmComponentBuilder;
import com.ibm.output.cyclondx.builder.CertificateComponentBuilder;
import com.ibm.output.cyclondx.builder.ICertificateComponentBuilder;
import com.ibm.output.cyclondx.builder.ProtocolComponentBuilder;
import com.ibm.output.util.Utils;
import java.util.Map;
import java.util.function.BiFunction;
import javax.annotation.Nonnull;
import org.cyclonedx.Version;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.component.crypto.RelatedCryptoMaterialProperties;
import org.cyclonedx.model.component.evidence.Occurrence;

/**
 * The CycloneDX 1.6 mapping. Later versions override the parts that differ. Mappings are stateless:
 * each {@link CBOMOutputFile} owns its occurrences, components and dependency graph.
 */
class CBOMMapping {
    static final Map<Version, CBOMMapping> BY_VERSION =
            Map.of(
                    Version.VERSION_16, new CBOMMapping(),
                    Version.VERSION_17, new CBOMMapping17());

    @Nonnull
    Component buildAlgorithm(@Nonnull Algorithm node, @Nonnull Occurrence occurrence) {
        final Map<Class<? extends INode>, INode> children = node.getChildren();
        return AlgorithmComponentBuilder.create()
                .algorithm(node)
                .mode(children.get(Mode.class))
                .curve(children.get(EllipticCurve.class))
                .parameterSetIdentifier(
                        Utils.oneOf(
                                children.get(KeyLength.class),
                                children.get(DigestSize.class),
                                children.get(ParameterSetIdentifier.class)))
                .padding(Utils.oneOf(children.get(OAEP.class), children.get(Padding.class)))
                .cryptoFunctions(
                        Utils.allExisting(
                                children.get(Decapsulate.class),
                                children.get(Decrypt.class),
                                children.get(Digest.class),
                                children.get(Encapsulate.class),
                                children.get(Encrypt.class),
                                children.get(Generate.class),
                                children.get(KeyDerivation.class),
                                children.get(KeyGeneration.class),
                                children.get(Sign.class),
                                children.get(Tag.class),
                                children.get(Verify.class)))
                .primitive(node)
                .occurrences(occurrence)
                .oid(children.get(Oid.class))
                .build();
    }

    @Nonnull
    Component buildProtocol(
            @Nonnull Protocol node,
            @Nonnull Occurrence occurrence,
            @Nonnull BiFunction<String, Algorithm, String> addAlgorithm) {
        final Map<Class<? extends INode>, INode> children = node.getChildren();
        return ProtocolComponentBuilder.create(addAlgorithm)
                .name(node)
                .type(node)
                .version(children.get(com.ibm.mapper.model.Version.class))
                .cipherSuites(children.get(CipherSuiteCollection.class))
                .occurrences(occurrence)
                .build();
    }

    @Nonnull
    ICertificateComponentBuilder certificateBuilder() {
        return CertificateComponentBuilder.create();
    }

    @Nonnull
    RelatedCryptoMaterialProperties materialProperties(@Nonnull ILocatedNode node) {
        return new RelatedCryptoMaterialProperties();
    }

    void writeFindings(@Nonnull ComponentRegistry registry, @Nonnull Bom bom) {
        registry.writeTo(bom);
    }
}

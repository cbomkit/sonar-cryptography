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
import com.ibm.output.cyclondx.builder.AlgorithmComponentBuilder;
import com.ibm.output.cyclondx.builder.CertificateComponentBuilder;
import com.ibm.output.cyclondx.builder.ConfigurationComponentBuilder;
import com.ibm.output.cyclondx.builder.IAlgorithmComponentBuilder;
import com.ibm.output.cyclondx.builder.ICertificateComponentBuilder;
import com.ibm.output.cyclondx.builder.IConfigurationComponentBuilder;
import com.ibm.output.cyclondx.builder.IProtocolComponentBuilder;
import com.ibm.output.cyclondx.builder.IRelatedCryptoMaterialComponentBuilder;
import com.ibm.output.cyclondx.builder.ProtocolComponentBuilder;
import com.ibm.output.cyclondx.builder.RelatedCryptoMaterialComponentBuilder;
import java.util.List;
import java.util.Map;
import java.util.function.BiFunction;
import javax.annotation.Nonnull;
import org.cyclonedx.Version;
import org.cyclonedx.model.Component;

/** A fresh builder for each occurrence. Only the cryptographic assets need 1.7 decorators. */
enum ComponentBuilders {
    V16,
    V17 {
        @Nonnull
        @Override
        IAlgorithmComponentBuilder algorithm() {
            return new AlgorithmComponentBuilder17();
        }

        @Nonnull
        @Override
        ICertificateComponentBuilder certificate() {
            return new CertificateComponentBuilder17();
        }

        @Nonnull
        @Override
        IProtocolComponentBuilder protocol(
                @Nonnull BiFunction<String, Algorithm, String> addAlgorithm) {
            return new ProtocolComponentBuilder17(addAlgorithm);
        }

        @Nonnull
        @Override
        IRelatedCryptoMaterialComponentBuilder material() {
            return new RelatedCryptoMaterialComponentBuilder17();
        }

        @Override
        void finish(@Nonnull List<Component> components, @Nonnull ComponentRegistry registry) {
            RelatedAssets17.resolve(components, registry);
        }
    };

    static final Map<Version, ComponentBuilders> BY_VERSION =
            Map.of(Version.VERSION_16, V16, Version.VERSION_17, V17);

    @Nonnull
    IAlgorithmComponentBuilder algorithm() {
        return AlgorithmComponentBuilder.create();
    }

    @Nonnull
    ICertificateComponentBuilder certificate() {
        return CertificateComponentBuilder.create();
    }

    @Nonnull
    IProtocolComponentBuilder protocol(
            @Nonnull BiFunction<String, Algorithm, String> addAlgorithm) {
        return ProtocolComponentBuilder.create(addAlgorithm);
    }

    @Nonnull
    IRelatedCryptoMaterialComponentBuilder material() {
        return RelatedCryptoMaterialComponentBuilder.create();
    }

    @Nonnull
    IConfigurationComponentBuilder configuration() {
        return ConfigurationComponentBuilder.create();
    }

    void finish(@Nonnull List<Component> components, @Nonnull ComponentRegistry registry) {
        // The 1.6 references are complete once the registry has merged the occurrences.
    }
}

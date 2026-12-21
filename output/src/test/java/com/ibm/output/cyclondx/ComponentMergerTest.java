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
package com.ibm.output.cyclondx;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.ArrayList;
import java.util.List;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Evidence;
import org.cyclonedx.model.component.crypto.AlgorithmProperties;
import org.cyclonedx.model.component.crypto.CryptoProperties;
import org.cyclonedx.model.component.crypto.enums.AssetType;
import org.cyclonedx.model.component.crypto.enums.CryptoFunction;
import org.cyclonedx.model.component.crypto.enums.Padding;
import org.cyclonedx.model.component.crypto.enums.Primitive;
import org.cyclonedx.model.component.evidence.Occurrence;
import org.junit.jupiter.api.Test;

/** Merging partially populated components, including cases no builder produces today. */
class ComponentMergerTest {
    private final ComponentMerger merger = new ComponentMerger();

    @Test
    void keptWithoutCryptoPropertiesGetsOnlyTheFunctions() {
        final Component kept = new Component();
        final Component incoming = algorithm(CryptoFunction.SIGN);

        merger.merge(kept, incoming);

        final CryptoProperties merged = kept.getCryptoProperties();
        assertThat(merged).isNotSameAs(incoming.getCryptoProperties());
        assertThat(merged.getAssetType()).isEqualTo(AssetType.ALGORITHM);
        assertThat(merged.getOid()).as("stated by only one").isNull();
        assertNoSingleValuedProperty(merged.getAlgorithmProperties());
        assertThat(merged.getAlgorithmProperties().getCryptoFunctions())
                .containsExactly(CryptoFunction.SIGN);
    }

    @Test
    void keptWithoutAlgorithmPropertiesGetsOnlyTheFunctions() {
        final Component kept = new Component();
        final CryptoProperties keptProperties = new CryptoProperties();
        keptProperties.setAssetType(AssetType.ALGORITHM);
        kept.setCryptoProperties(keptProperties);
        final Component incoming = algorithm(CryptoFunction.SIGN);

        merger.merge(kept, incoming);

        final AlgorithmProperties merged = kept.getCryptoProperties().getAlgorithmProperties();
        assertThat(merged).isNotSameAs(incoming.getCryptoProperties().getAlgorithmProperties());
        assertNoSingleValuedProperty(merged);
        assertThat(merged.getCryptoFunctions()).containsExactly(CryptoFunction.SIGN);
    }

    @Test
    void doesNotShareStateWithTheIncomingComponent() {
        final Component kept = algorithm(CryptoFunction.SIGN);
        final Component incoming = algorithm(CryptoFunction.VERIFY);

        merger.merge(kept, incoming);
        incoming.getCryptoProperties().getAlgorithmProperties().getCryptoFunctions().clear();

        final AlgorithmProperties merged = kept.getCryptoProperties().getAlgorithmProperties();
        assertThat(merged.getCryptoFunctions())
                .containsExactly(CryptoFunction.SIGN, CryptoFunction.VERIFY);
        assertThat(merged.getPadding()).isEqualTo(Padding.PKCS1V15);
        assertThat(merged.getPrimitive()).isEqualTo(Primitive.SIGNATURE);
        assertThat(kept.getCryptoProperties().getOid()).isEqualTo("1.2.3");
    }

    @Test
    void leavesADifferentKindOfAssetAlone() {
        final Component kept = new Component();
        final CryptoProperties protocol = new CryptoProperties();
        protocol.setAssetType(AssetType.PROTOCOL);
        kept.setCryptoProperties(protocol);

        merger.merge(kept, algorithm(CryptoFunction.SIGN));

        assertThat(kept.getCryptoProperties()).isSameAs(protocol);
        assertThat(protocol.getAlgorithmProperties()).isNull();
    }

    @Test
    void keepsEachOccurrenceOnceInFirstSeenOrder() {
        final Component kept = withOccurrences(occurrence("a.pem"), occurrence("a.pem"));
        final List<Occurrence> original = kept.getEvidence().getOccurrences();

        merger.merge(kept, withOccurrences(occurrence("b.pem"), occurrence("a.pem")));
        merger.merge(kept, withOccurrences(occurrence("c.pem"), occurrence("b.pem")));
        merger.merge(kept, new Component());

        assertThat(kept.getEvidence().getOccurrences())
                .extracting(Occurrence::getLocation)
                .containsExactly("a.pem", "b.pem", "c.pem");
        assertThat(original).hasSize(2);
    }

    @Test
    void reindexesOccurrencesReplacedBetweenMerges() {
        final Component kept = withOccurrences(occurrence("a.pem"));
        merger.merge(kept, withOccurrences(occurrence("b.pem")));

        // A caller may replace the list. Later merges must start from the replacement.
        kept.getEvidence().setOccurrences(new ArrayList<>(List.of(occurrence("c.pem"))));
        merger.merge(kept, withOccurrences(occurrence("b.pem"), occurrence("c.pem")));

        assertThat(kept.getEvidence().getOccurrences())
                .extracting(Occurrence::getLocation)
                .containsExactly("c.pem", "b.pem");
    }

    @Nonnull
    private static Component withOccurrences(@Nonnull Occurrence... occurrences) {
        final Evidence evidence = new Evidence();
        evidence.setOccurrences(new ArrayList<>(List.of(occurrences)));
        final Component component = new Component();
        component.setEvidence(evidence);
        return component;
    }

    @Nonnull
    private static Occurrence occurrence(@Nonnull String location) {
        final Occurrence occurrence = new Occurrence();
        occurrence.setLocation(location);
        return occurrence;
    }

    @Nonnull
    private static Component algorithm(@Nonnull CryptoFunction function) {
        final AlgorithmProperties algorithmProperties = new AlgorithmProperties();
        algorithmProperties.setPrimitive(Primitive.SIGNATURE);
        algorithmProperties.setPadding(Padding.PKCS1V15);
        algorithmProperties.setParameterSetIdentifier("2048");
        algorithmProperties.setCryptoFunctions(new ArrayList<>(List.of(function)));
        final CryptoProperties cryptoProperties = new CryptoProperties();
        cryptoProperties.setAssetType(AssetType.ALGORITHM);
        cryptoProperties.setOid("1.2.3");
        cryptoProperties.setAlgorithmProperties(algorithmProperties);
        final Component component = new Component();
        component.setCryptoProperties(cryptoProperties);
        return component;
    }

    private static void assertNoSingleValuedProperty(@Nullable AlgorithmProperties properties) {
        assertThat(properties).isNotNull();
        assertThat(properties.getPrimitive()).isNull();
        assertThat(properties.getPadding()).isNull();
        assertThat(properties.getParameterSetIdentifier()).isNull();
    }
}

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

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

import com.ibm.mapper.model.material.AbstractCryptographyMaterial.Role;
import com.ibm.output.cyclondx.ComponentRegistry.ResolvedReference;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import org.cyclonedx.model.component.crypto.RelatedCryptographicAsset;
import org.junit.jupiter.api.Test;

class RelatedAssets17Test {

    @Test
    void buildsTheSameEntriesOnEveryCall() {
        var assets =
                new RelatedAssets17(
                        Map.of("key", "publicKey", "sha", "algorithm"),
                        List.of(new ResolvedReference(ReferenceType.ISSUER, "root")));
        assets.add("key");
        assets.add("sha");
        assets.add("unreported");
        assets.add(null);

        // Field entries come first in the order added, then the resolved references.
        var expected =
                List.of(
                        tuple("publicKey", "key"),
                        tuple("algorithm", "sha"),
                        tuple("issuer", "root"));
        assertThat(assets.build())
                .extracting(RelatedCryptographicAsset::getType, RelatedCryptographicAsset::getRef)
                .containsExactlyElementsOf(expected);
        assertThat(assets.build())
                .extracting(RelatedCryptographicAsset::getType, RelatedCryptographicAsset::getRef)
                .containsExactlyElementsOf(expected);
    }

    @Test
    void omitsTheFieldWithoutEntries() {
        assertThat(new RelatedAssets17(Map.of(), List.of()).build()).isNull();
    }

    @Test
    void writesEachReferenceTypeUnderItsSchemaName() {
        assertThat(ReferenceType.values())
                .extracting(ReferenceType::name17)
                .containsExactly("issuer", "signer", "digest", "timestamp", "signature");

        // Every model role has its own reference type of the same name.
        assertThat(Arrays.stream(Role.values()).map(ReferenceType::of))
                .extracting(Enum::name)
                .containsExactlyElementsOf(Arrays.stream(Role.values()).map(Enum::name).toList());
    }
}

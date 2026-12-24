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
package com.ibm.mapper.model;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.mapper.model.EnrichmentHints.DefaultRequested;
import com.ibm.mapper.model.algorithms.AES;
import com.ibm.mapper.model.algorithms.Argon2;
import com.ibm.mapper.model.algorithms.RSA;
import com.ibm.mapper.model.algorithms.RSAssaPSS;
import com.ibm.mapper.model.algorithms.ascon.Ascon128;
import com.ibm.mapper.model.mode.CBC;
import com.ibm.mapper.model.mode.ECB;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.List;
import org.junit.jupiter.api.Test;

class AlgorithmTest {

    private static final DetectionLocation LOCATION =
            new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");

    @Test
    void deepCopyKeepsAesTypeAndSeparatesModeBranches() {
        AES cbc = new AES(128, new CBC(LOCATION), LOCATION);

        INode ecb = cbc.deepCopy();
        assertThat(ecb).isExactlyInstanceOf(AES.class);
        ecb.put(new ECB(LOCATION));

        assertThat(cbc.asString()).isEqualTo("AES-128-CBC");
        assertThat(ecb.asString()).isEqualTo("AES-128-ECB");
        assertThat(ecb.getChildren()).isNotSameAs(cbc.getChildren());
        assertThat(ecb.hasChildOfType(KeyLength.class).orElseThrow())
                .isNotSameAs(cbc.hasChildOfType(KeyLength.class).orElseThrow());

        ecb.put(new KeyLength(256, LOCATION));
        assertThat(cbc.asString()).isEqualTo("AES-128-CBC");
        assertThat(ecb.asString()).isEqualTo("AES-256-ECB");
    }

    @Test
    void argon2CostAndNameFollowTheChildOnEachCopy() {
        // Copy the cost node along with the variant.
        final Argon2.Cost cost = new Argon2.Cost(65_536, 3, 4);
        final Argon2 original = new Argon2("id", cost, LOCATION);
        final Argon2 copy = (Argon2) original.deepCopy();
        assertThat(copy.hasChildOfType(Argon2Cost.class).orElseThrow())
                .isNotSameAs(original.hasChildOfType(Argon2Cost.class).orElseThrow())
                .isEqualTo(new Argon2Cost(cost, LOCATION));

        // Removing the cost leaves a variant-only detection.
        copy.removeChildOfType(Argon2Cost.class);
        assertThat(copy.getCost()).isEmpty();
        assertThat(copy.asString()).isEqualTo("Argon2id");
        assertThat(copy.hasSameStructureAs(new Argon2("id", LOCATION))).isTrue();

        // Supplying a new cost on the copy leaves the original definition intact.
        final Argon2.Cost replacement = new Argon2.Cost(65_536, 3, 2);
        copy.put(new Argon2Cost(replacement, LOCATION));
        assertThat(copy.getCost()).contains(replacement);
        assertThat(copy.asString()).isEqualTo("Argon2id-65536-3-2");
        assertThat(original.getCost()).contains(cost);
        assertThat(original.asString()).isEqualTo("Argon2id-65536-3-4");
        assertThat(copy.hasSameStructureAs(original)).isFalse();
    }

    @Test
    void copyingNestedPropertiesLeavesTheOriginalTreeIntact() {
        // Property copy constructors receive the source's child map.
        final Padding padding = new Padding("PSS", LOCATION);
        final SaltLength length = new SaltLength(32, LOCATION);
        padding.put(length);
        final RSAssaPSS rsa = new RSAssaPSS(LOCATION);
        rsa.put(padding);

        // Copying must neither replace the original child nor share its mutable map.
        final INode copy = rsa.deepCopy();
        final INode copiedPadding = copy.hasChildOfType(Padding.class).orElseThrow();
        final INode copiedLength = copiedPadding.hasChildOfType(SaltLength.class).orElseThrow();
        assertThat(padding.getChildren().get(SaltLength.class)).isSameAs(length);
        assertThat(copiedLength).isNotSameAs(length);
        assertThat(copiedLength.getChildren()).isNotSameAs(length.getChildren());

        // Removing a parameter from one branch leaves the other branch untouched.
        padding.removeChildOfType(SaltLength.class);
        assertThat(copiedPadding.getChildren().get(SaltLength.class)).isSameAs(copiedLength);
    }

    @Test
    void deepCopyKeepsIndirectAndSpecializedTypes() {
        assertThat(new Ascon128(LOCATION).deepCopy()).isExactlyInstanceOf(Ascon128.class);
        assertThat(new EllipticCurveAlgorithm(LOCATION).deepCopy())
                .isExactlyInstanceOf(EllipticCurveAlgorithm.class);

        RSA rsa = new RSA(2048, LOCATION);
        INode copy = rsa.deepCopy();
        assertThat(copy).isExactlyInstanceOf(RSA.class);
        assertThat(copy.hasChildOfType(KeyLength.class).orElseThrow())
                .isNotSameAs(rsa.hasChildOfType(KeyLength.class).orElseThrow());
    }

    @Test
    void deepCopyKeepsMetadata() {
        Algorithm original = new Algorithm("AES", BlockCipher.class, LOCATION, NodeOrigin.DEFAULT);

        Algorithm copy = (Algorithm) original.deepCopy();

        assertThat(copy.getName()).isEqualTo(original.getName());
        assertThat(copy.getKind()).isEqualTo(original.getKind());
        assertThat(copy.getDetectionContext()).isSameAs(original.getDetectionContext());
        assertThat(copy.getOrigin()).isEqualTo(NodeOrigin.DEFAULT);
    }

    @Test
    void copiedBranchesCanRequestDifferentDefaultsForSeveralParameters() {
        final AES original = new AES(LOCATION);
        EnrichmentHints.add(original, new DefaultRequested(KeyLength.class));

        final AES branch = (AES) original.deepCopy();
        EnrichmentHints.add(branch, new DefaultRequested(Mode.class));

        assertThat(EnrichmentHints.has(branch, new DefaultRequested(KeyLength.class))).isTrue();
        assertThat(EnrichmentHints.has(branch, new DefaultRequested(Mode.class))).isTrue();
        assertThat(EnrichmentHints.has(original, new DefaultRequested(Mode.class))).isFalse();
        assertThat(branch.getChildren()).doesNotContainKeys(KeyLength.class, Mode.class);
    }

    @Test
    void recastConstructor_shouldCopyChildrenMap() {
        DetectionLocation detectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");

        // Create an original algorithm with a child
        Algorithm original = new Algorithm("AES", BlockCipher.class, detectionLocation);
        Algorithm child = new Algorithm("GCM", BlockCipher.class, detectionLocation);
        original.put(child);

        // Recast the algorithm
        Algorithm recast = new Algorithm(original, AuthenticatedEncryption.class);

        // The children maps must not be the same instance
        assertThat(recast.getChildren()).isNotSameAs(original.getChildren());

        // The children maps must have equal content
        assertThat(recast.getChildren()).isEqualTo(original.getChildren());

        // Mutating the recast's children must not affect the original
        recast.getChildren().clear();
        assertThat(original.getChildren()).isNotEmpty();
        assertThat(original.hasChildOfType(BlockCipher.class)).isPresent();
    }
}

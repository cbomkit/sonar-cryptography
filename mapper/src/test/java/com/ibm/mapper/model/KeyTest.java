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

import com.ibm.mapper.model.algorithms.RSA;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;

class KeyTest {

    /**
     * A small test-only subclass to exercise the protected recast constructor {@link Key#Key(Key,
     * DetectionLocation, Class)}.
     */
    private static final class TestKey extends Key {
        TestKey(@Nonnull Key key, @Nonnull DetectionLocation detectionLocation) {
            super(key, detectionLocation, TestKey.class);
        }
    }

    @Test
    void recastConstructor_shouldCopyChildrenMap() {
        DetectionLocation detectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), () -> "SSL");

        // Create an original key with a child via its IAlgorithm constructor
        Algorithm algorithm = new Algorithm("AES", BlockCipher.class, detectionLocation);
        Key original = new Key(algorithm);

        // Verify the original has children
        assertThat(original.getChildren()).isNotEmpty();

        // Recast the key using the protected constructor
        TestKey recast = new TestKey(original, detectionLocation);

        // The children maps must not be the same instance
        assertThat(recast.getChildren()).isNotSameAs(original.getChildren());

        // The children maps must have equal content
        assertThat(recast.getChildren()).isEqualTo(original.getChildren());

        // Mutating the recast's children must not affect the original
        recast.getChildren().clear();
        assertThat(original.getChildren()).isNotEmpty();
        assertThat(original.hasChildOfType(BlockCipher.class)).isPresent();
    }

    @ParameterizedTest
    @NullSource
    @ValueSource(strings = {"PEM", "DER", "OpenSSH", "PKCS#8", "vendor/custom-key"})
    void recordsMetadataWithoutAnAlgorithm(String keyFormat) {
        // Each concrete key type can describe file evidence without an algorithm child.
        DetectionLocation location = new DetectionLocation("keys/input.key");
        List<Key> keys =
                List.of(new PublicKey(location, keyFormat), new PrivateKey(location, keyFormat));

        // Unknown metadata stays absent, including after the key is copied.
        for (Key key : keys) {
            Key copy = (Key) key.deepCopy();
            assertThat(key.getChildren()).isEmpty();
            assertThat(key.getDetectionContext()).isEqualTo(location);
            assertThat(key.getKeyFormat().orElse(null)).isEqualTo(keyFormat);
            assertThat(copy).isEqualTo(key).isNotSameAs(key);
            assertThat(copy.getClass()).isEqualTo(key.getClass());
            assertThat(copy.getChildren()).isNotSameAs(key.getChildren());
        }
    }

    @Test
    void publicKeyContentCannotBeMutatedByCallers() {
        // The key owns a snapshot of the supplied bytes, independent of the caller's buffer.
        DetectionLocation location = new DetectionLocation("keys/public.pem");
        byte[] content = {0x00, 0x01, (byte) 0xff};
        byte[] expected = content.clone();
        RSA algorithm = new RSA(location);
        PublicKey key = new PublicKey(location, "vendor/custom-key", algorithm, content);
        content[0] = 0x01;

        // Accessors, copies, and recasts must preserve the original content and format.
        byte[] returned = key.getPublicKeyContent().orElseThrow();
        returned[0] = 0x01;
        PublicKey copy = (PublicKey) key.deepCopy();
        PublicKey recast = new PublicKey(key);
        for (PublicKey result : List.of(key, copy, recast)) {
            assertThat(result.getPublicKeyContent().orElseThrow()).containsExactly(expected);
            assertThat(result.getKeyFormat()).contains("vendor/custom-key");
            assertThat(result).isEqualTo(key).hasSameHashCodeAs(key);
        }

        // Distinct formats and public content must not collapse into the same model value.
        assertThat(new PublicKey(location, "DER", algorithm, expected)).isNotEqualTo(key);
        assertThat(new PublicKey(location, "vendor/custom-key", algorithm, returned))
                .isNotEqualTo(key);
    }

    @Test
    void copiesTheAlgorithmTreeAndKeepsAnIndependentKeyOccurrence() {
        // The key can occur in a different file from its algorithm evidence.
        DetectionLocation algorithmLocation = new DetectionLocation("algorithm.txt");
        DetectionLocation keyLocation = new DetectionLocation("keys/private.der");
        RSA algorithm = new RSA(2048, algorithmLocation);
        PrivateKey key = new PrivateKey(keyLocation, "DER", algorithm);

        // Copying retains the private key's type and metadata but isolates mutable children.
        PrivateKey copy = (PrivateKey) key.deepCopy();
        Algorithm copiedAlgorithm =
                (Algorithm) copy.hasChildOfType(PublicKeyEncryption.class).orElseThrow();
        assertThat(copy.getDetectionContext()).isEqualTo(keyLocation);
        assertThat(copy.getKeyFormat()).contains("DER");
        assertThat(copiedAlgorithm.getDetectionContext()).isEqualTo(algorithmLocation);
        assertThat(copiedAlgorithm).isNotSameAs(algorithm);
        copiedAlgorithm.removeChildOfType(KeyLength.class);
        assertThat(algorithm.hasChildOfType(KeyLength.class)).isPresent();
    }

    @Test
    void comparesKeyFormatsByValue() {
        // Equivalent format strings can come from different detector buffers.
        DetectionLocation location = new DetectionLocation("keys/private.key");
        RSA algorithm = new RSA(location);
        PrivateKey key = new PrivateKey(location, "PKCS#8", algorithm);
        PrivateKey sameFormat = new PrivateKey(location, new String("PKCS#8"), algorithm);

        // String identity must not change key equality, while different formats stay distinct.
        assertThat(sameFormat).isEqualTo(key).hasSameHashCodeAs(key);
        assertThat(new PrivateKey(location, "PEM", algorithm)).isNotEqualTo(key);
    }

    @Test
    void unknownKeysHaveDistinctNamesThatSurviveCopying() {
        // Separate keys at the same location still need distinguishable fallback names.
        DetectionLocation location = new DetectionLocation("keys/public.pem");
        PublicKey first = new PublicKey(location, "PEM");
        PublicKey second = new PublicKey(location, "PEM");
        assertThat(first.getName()).isEqualTo("key@" + first.getUuid());
        assertThat(first.asString()).isEqualTo(first.getName());
        assertThat(second.getName()).isNotEqualTo(first.getName());
        assertThat(second).isNotEqualTo(first);

        // Copies and recasts to the same kind retain the original identity.
        for (Key copy : List.of((Key) first.deepCopy(), new PublicKey(first))) {
            assertThat(copy.getName()).isEqualTo(first.getName());
            assertThat(copy.getUuid()).isEqualTo(first.getUuid());
        }

        // A different kind must not share a component reference with the original key.
        PrivateKey privateKey = new PrivateKey(first);
        assertThat(privateKey.getUuid()).isNotEqualTo(first.getUuid());
        assertThat(privateKey.getName()).isEqualTo("key@" + privateKey.getUuid());

        // Known algorithms retain their existing model names.
        Key known = new Key(new RSA(location));
        assertThat(known.getName()).isEqualTo("RSA");
        assertThat(known.asString()).isEqualTo("RSA");
    }
}

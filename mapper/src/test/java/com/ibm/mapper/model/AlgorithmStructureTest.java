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
package com.ibm.mapper.model;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.mapper.model.algorithms.AES;
import com.ibm.mapper.model.algorithms.Argon2;
import com.ibm.mapper.model.algorithms.CMAC;
import com.ibm.mapper.model.algorithms.MGF1;
import com.ibm.mapper.model.algorithms.RSA;
import com.ibm.mapper.model.algorithms.SHA2;
import com.ibm.mapper.model.algorithms.TripleDES;
import com.ibm.mapper.model.functionality.Encrypt;
import com.ibm.mapper.model.mode.CBC;
import com.ibm.mapper.model.mode.CCM;
import com.ibm.mapper.model.mode.GCM;
import com.ibm.mapper.model.padding.OAEP;
import com.ibm.mapper.model.padding.PKCS5;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;

class AlgorithmStructureTest {
    private static final DetectionLocation FIRST = new DetectionLocation("first.java");
    private static final DetectionLocation SECOND = new DetectionLocation("second.java");

    @Test
    void ignoresOccurrenceMetadataAtEveryLevel() {
        // The second occurrence supplies the same values through defaults and enrichment.
        final AES detected = new AES(128, new GCM(FIRST), FIRST);
        final Algorithm enriched =
                new Algorithm("AES", BlockCipher.class, SECOND, NodeOrigin.ENRICHED);
        enriched.put(new GCM(SECOND));
        enriched.put(KeyLength.ofDefault(128, SECOND));
        enriched.put(new BlockSize(128, SECOND));
        enriched.put(new Encrypt(SECOND));
        enriched.addProperty("test:provider", "example");

        // Ordinary equality still distinguishes the two detections.
        assertThat(detected).isNotEqualTo(enriched);
        assertThat(detected.hasSameStructureAs(enriched)).isTrue();
        assertThat(enriched.hasSameStructureAs(detected)).isTrue();
        assertThat(detected.structure()).hasSameHashCodeAs(enriched.structure());
    }

    @Test
    void distinguishesThePrimitiveAndParametersEvenAtTheSameLocation() {
        // Recasting preserves the display name. Changing a child preserves ordinary equality.
        final AES cipher = new AES(128, new GCM(FIRST), FIRST);
        final AES wrapping = new AES(KeyWrap.class, cipher);
        final AES longer = new AES(256, new GCM(FIRST), FIRST);

        // Missing parameters are distinct from supplied values.
        assertThat(wrapping.asString()).isEqualTo(cipher.asString());
        assertThat(cipher.hasSameStructureAs(wrapping)).isFalse();
        assertThat(cipher).isEqualTo(longer);
        assertThat(cipher.hasSameStructureAs(longer)).isFalse();
        assertThat(cipher.hasSameStructureAs(new AES(new GCM(FIRST), FIRST))).isFalse();
    }

    @Test
    void keepsModeParametersScopedToTheirMode() {
        // A generic mode and a specialized mode can render the same parameters differently.
        final AES specialized = new AES(new CCM(96, FIRST), FIRST);
        final Mode mode = new Mode("CCM", SECOND);
        mode.put(new TagLength(96, SECOND));
        final AES generic = new AES(mode, SECOND);
        assertThat(specialized.asString()).isNotEqualTo(generic.asString());
        assertThat(specialized.hasSameStructureAs(generic)).isTrue();

        // Moving the value to the cipher changes which node it describes.
        mode.removeChildOfType(TagLength.class);
        generic.put(new TagLength(96, SECOND));
        assertThat(specialized.hasSameStructureAs(generic)).isFalse();
    }

    @Test
    void acceptsBothOaepLayoutsAndKeepsTheMaskDigestSeparate() {
        // Translators put the OAEP arguments on the padding or directly on RSA.
        final RSA nested = new RSA(FIRST);
        nested.put(new OAEP(new SHA2(256, FIRST), new MGF1(new SHA2(384, FIRST))));
        final RSA direct = new RSA(SECOND);
        direct.put(new OAEP(SECOND));
        direct.put(new SHA2(256, SECOND));
        direct.put(new MGF1(new SHA2(384, SECOND)));
        assertThat(nested.hasSameStructureAs(direct)).isTrue();

        // The mask digest is absent from both display names.
        direct.put(new MGF1(new SHA2(512, SECOND)));
        assertThat(nested.asString()).isEqualTo(direct.asString());
        assertThat(nested.hasSameStructureAs(direct)).isFalse();
    }

    @Test
    void aStoredStructureSurvivesChangesToNestedNodes() {
        // Register the original definition before the caller reuses the tree.
        final AES cipher = new AES(128, FIRST);
        final CMAC mac = new CMAC(cipher);
        final Map<AlgorithmStructure, String> registered = new HashMap<>();
        registered.put(mac.structure(), "original");

        // A fresh equivalent tree must still find the original entry.
        cipher.put(new KeyLength(256, FIRST));
        final CMAC original = new CMAC(new AES(128, SECOND));
        assertThat(mac.hasSameStructureAs(original)).isFalse();
        assertThat(registered.get(original.structure())).isEqualTo("original");
        assertThat(registered).doesNotContainKey(mac.structure());
    }

    @Test
    void includesArgon2CostsStoredOutsideTheChildMap() {
        // Each occurrence has the same variant in its child map.
        final Argon2 first = new Argon2("id", new Argon2.Cost(65536, 3, 4), FIRST);
        final Argon2 same = new Argon2("id", new Argon2.Cost(65536, 3, 4), SECOND);
        final Argon2 morePasses = new Argon2("id", new Argon2.Cost(65536, 4, 4), FIRST);

        // The cost tuple is compared by value.
        assertThat(first.hasSameStructureAs(same)).isTrue();
        assertThat(first.hasSameStructureAs(morePasses)).isFalse();
    }

    @Test
    void onlyTripleDesIgnoresProviderPadding() {
        // A provider can report padding that is absent from the key's encoding.
        final TripleDES tripleDes = new TripleDES(192, new CBC(FIRST), FIRST);
        final AES aes = new AES(192, new CBC(FIRST), FIRST);
        final TripleDES paddedTripleDes =
                new TripleDES(192, new CBC(SECOND), new PKCS5(SECOND), SECOND);
        final AES paddedAes = new AES(192, new CBC(SECOND), new PKCS5(SECOND), SECOND);

        // Other block ciphers still distinguish padding variants.
        assertThat(tripleDes.hasSameStructureAs(paddedTripleDes)).isTrue();
        assertThat(aes.hasSameStructureAs(paddedAes)).isFalse();
    }
}

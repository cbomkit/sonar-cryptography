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
import com.ibm.mapper.model.collections.AssetCollection;
import com.ibm.mapper.model.functionality.Encrypt;
import com.ibm.mapper.model.mode.CBC;
import com.ibm.mapper.model.mode.CCM;
import com.ibm.mapper.model.mode.GCM;
import com.ibm.mapper.model.padding.OAEP;
import com.ibm.mapper.model.padding.PKCS5;
import com.ibm.mapper.model.padding.PKCS7;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;

class NodeComparisonTest {
    private static final DetectionLocation FIRST = new DetectionLocation("first.java");
    private static final DetectionLocation SECOND = new DetectionLocation("second.java");

    /** A composite parameter known only to this test. */
    private static final class ParameterGroup extends Property implements IAlgorithmParameter {
        private ParameterGroup(@Nonnull DetectionLocation location) {
            super(ParameterGroup.class, location);
        }

        @Override
        public @Nonnull String asString() {
            return "group";
        }

        @Override
        public @Nonnull ParameterGroup deepCopy() {
            final ParameterGroup copy = new ParameterGroup(detectionLocation);
            children.values().forEach(child -> copy.put(child.deepCopy()));
            return copy;
        }
    }

    @Test
    void includesNewParameterTypesThroughTheMarker() {
        // A marked group contributes to identity even though Algorithm has never seen its type.
        final Algorithm first = new Algorithm("Example", BlockCipher.class, FIRST);
        final Algorithm second = new Algorithm("Example", BlockCipher.class, SECOND);
        final ParameterGroup group = new ParameterGroup(FIRST);
        group.put(new KeyLength(128, FIRST));
        first.put(group);
        assertThat(first.hasSameStructureAs(second)).isFalse();

        // The group delegates comparison of its children to the existing node implementations.
        final ParameterGroup copy = group.deepCopy();
        second.put(copy);
        assertThat(first.hasSameStructureAs(second)).isTrue();
        copy.put(new KeyLength(256, SECOND));
        assertThat(first.hasSameStructureAs(second)).isFalse();
    }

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
    }

    @Test
    void comparesChildrenByKindAndValueThroughTheNodeInterface() {
        // The parent uses the default comparison and delegates to its algorithm and properties.
        final INode first = new SecretKey(new AES(128, FIRST));
        final INode second = new SecretKey(new AES(128, SECOND));
        assertThat(first.hasSameStructureAs(second)).isTrue();
        second.put(new AES(256, SECOND));
        assertThat(first.hasSameStructureAs(second)).isFalse();

        // Equal numbers have different meanings on different parameter kinds.
        final INode length = new KeyLength(128, FIRST);
        assertThat(length.hasSameStructureAs(KeyLength.ofDefault(128, SECOND))).isTrue();
        assertThat(length.hasSameStructureAs(new KeyLength(256, FIRST))).isFalse();
        assertThat(length.hasSameStructureAs(new BlockSize(128, FIRST))).isFalse();
    }

    @Test
    void comparesCollectionMembersInOrderEvenWhenTheyHaveTheSameKind() {
        // The two members have identical names but use different digests.
        final INode collection =
                new AssetCollection(
                        List.of(new MGF1(new SHA2(256, FIRST)), new MGF1(new SHA2(384, FIRST))));
        final MGF1 first = new MGF1(new SHA2(256, SECOND));
        final MGF1 second = new MGF1(new SHA2(384, SECOND));

        // A missing or reordered member changes the structure.
        assertThat(collection.hasSameStructureAs(new AssetCollection(List.of(first, second))))
                .isTrue();
        assertThat(collection.hasSameStructureAs(new AssetCollection(List.of(second, first))))
                .isFalse();
        assertThat(collection.hasSameStructureAs(new AssetCollection(List.of(first)))).isFalse();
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
    void comparesNamedParametersByBothKindAndName() {
        // All modes share the same kind, even when they have no children.
        final INamedParameter mode = new GCM(FIRST);
        assertThat(mode.hasSameStructureAs(new Mode("GCM", SECOND))).isTrue();
        assertThat(mode.hasSameStructureAs(new CBC(FIRST))).isFalse();

        // A shared name cannot make different kinds interchangeable.
        final INamedParameter padding = new Padding("GCM", FIRST);
        final INamedParameter algorithm = new Algorithm("GCM", BlockCipher.class, FIRST);
        assertThat(mode.hasSameStructureAs(padding)).isFalse();
        assertThat(padding.hasSameStructureAs(algorithm)).isFalse();
        assertThat(algorithm.hasSameStructureAs(mode)).isFalse();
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
    void groupsOaepParametersDuringConstructionInAnyOrder() {
        // A scanner can supply the padding before, between or after its parameters.
        final RSA nested = new RSA(FIRST);
        nested.put(new OAEP(new SHA2(256, FIRST), new MGF1(new SHA2(384, FIRST))));
        final OAEP padding = new OAEP(SECOND);
        final SHA2 digest = new SHA2(256, SECOND);
        final MGF1 mask = new MGF1(new SHA2(384, SECOND));
        final List<List<INode>> orders =
                List.of(
                        List.of(padding, digest, mask),
                        List.of(mask, padding, digest),
                        List.of(digest, mask, padding));

        // Both the tree and the name are canonical before comparison or output.
        for (List<INode> inputs : orders) {
            final RSA rsa = new RSA(SECOND);
            inputs.forEach(rsa::put);
            assertThat(rsa.getChildren())
                    .doesNotContainKeys(MessageDigest.class, MaskGenerationFunction.class);
            final OAEP oaep = (OAEP) rsa.hasChildOfType(Padding.class).orElseThrow();
            assertThat(oaep.getDigest().orElseThrow()).isSameAs(digest);
            assertThat(oaep.getMGF().orElseThrow()).isSameAs(mask);
            assertThat(rsa.asString()).isEqualTo(nested.asString());
            assertThat(nested.hasSameStructureAs(rsa)).isTrue();
            assertThat(rsa.hasSameStructureAs(nested)).isTrue();
        }

        // An OAEP node reused for another key must still have unknown parameters.
        assertThat(padding.getChildren()).isEmpty();
    }

    @Test
    void keepsEachDigestWithItsParent() {
        // The same two digests play different roles in these definitions.
        final RSA first = new RSA(FIRST);
        first.put(new OAEP(new SHA2(256, FIRST), new MGF1(new SHA2(384, FIRST))));
        final RSA swapped = new RSA(SECOND);
        swapped.put(new OAEP(new SHA2(384, SECOND), new MGF1(new SHA2(256, SECOND))));
        assertThat(first.hasSameStructureAs(swapped)).isFalse();

        // The mask digest is absent from both display names.
        final RSA differentMask = new RSA(SECOND);
        differentMask.put(new OAEP(new SHA2(256, SECOND), new MGF1(new SHA2(512, SECOND))));
        assertThat(first.asString()).isEqualTo(differentMask.asString());
        assertThat(first.hasSameStructureAs(differentMask)).isFalse();
    }

    @Test
    void comparesPaddingChildrenAtTheirOwnLevel() {
        // An ordinary padding keeps its own parameters, just like a mode.
        final Padding padding = new Padding("Example", FIRST);
        padding.put(new SaltLength(32, FIRST));
        final Algorithm nested = new Algorithm("Example", BlockCipher.class, FIRST);
        nested.put(padding);

        // Moving the same value to the parent changes the structure.
        final Algorithm direct = new Algorithm("Example", BlockCipher.class, SECOND);
        direct.put(new Padding("Example", SECOND));
        direct.put(new SaltLength(32, SECOND));
        assertThat(nested.hasSameStructureAs(direct)).isFalse();
        assertThat(direct.hasSameStructureAs(nested)).isFalse();
    }

    @Test
    void comparesPaddingOnItsOwnAndAsPartOfAnAlgorithm() {
        // Standalone padding owns its parameters, including the mask's own digest.
        final Padding padding = new OAEP(new SHA2(256, FIRST), new MGF1(new SHA2(384, FIRST)));
        final Padding same = new OAEP(new SHA2(256, SECOND), new MGF1(new SHA2(384, SECOND)));
        assertThat(padding.hasSameStructureAs(same)).isTrue();
        assertThat(padding.hasSameStructureAs(new OAEP(SECOND))).isFalse();
        assertThat(padding.hasSameStructureAs(new PKCS5(SECOND))).isFalse();

        // Repeating a parameter on the cipher adds no information. A conflict must be preserved.
        final RSA nested = new RSA(FIRST);
        nested.put(padding);
        final RSA both = new RSA(SECOND);
        both.put(same);
        both.put(new SHA2(256, SECOND));
        assertThat(both.hasChildOfType(MessageDigest.class)).isEmpty();
        assertThat(nested.hasSameStructureAs(both)).isTrue();
        assertThat(both.hasSameStructureAs(nested)).isTrue();
        both.put(new SHA2(512, SECOND));
        assertThat(both.hasChildOfType(MessageDigest.class).map(INode::asString))
                .contains("SHA-512");
        assertThat(same.hasChildOfType(MessageDigest.class).map(INode::asString))
                .contains("SHA-256");
        assertThat(nested.hasSameStructureAs(both)).isFalse();
        assertThat(both.hasSameStructureAs(nested)).isFalse();
    }

    @Test
    void comparesNestedAlgorithmsAfterTheSourceChanges() {
        // The copy keeps the original parameter even when the caller reuses the tree.
        final AES cipher = new AES(128, FIRST);
        final CMAC mac = new CMAC(cipher);
        final INode copy = mac.deepCopy();

        // The display name of both variants is CMAC-AES.
        cipher.put(new KeyLength(256, FIRST));
        final CMAC original = new CMAC(new AES(128, SECOND));
        assertThat(mac.hasSameStructureAs(original)).isFalse();
        assertThat(copy.hasSameStructureAs(original)).isTrue();
        assertThat(copy.hasSameStructureAs(mac)).isFalse();
    }

    @Test
    void comparesArgon2CostsAsChildParameters() {
        // The variant is the same across all occurrences.
        final Argon2 first = new Argon2("id", new Argon2.Cost(65536, 3, 4), FIRST);
        final Argon2 same = new Argon2("id", new Argon2.Cost(65536, 3, 4), SECOND);
        final Argon2 morePasses = new Argon2("id", new Argon2.Cost(65536, 4, 4), FIRST);

        // Both a different cost and an unknown cost change the definition.
        assertThat(first.hasSameStructureAs(same)).isTrue();
        assertThat(first.hasSameStructureAs(morePasses)).isFalse();
        assertThat(first.hasSameStructureAs(new Argon2("id", FIRST))).isFalse();

        // Recasting as a plain algorithm keeps all defining parameters.
        final Algorithm generic = new Algorithm(first, PasswordBasedKeyDerivationFunction.class);
        assertThat(first.hasSameStructureAs(generic)).isTrue();
        assertThat(generic.hasSameStructureAs(first)).isTrue();
        assertThat(generic.hasSameStructureAs(morePasses)).isFalse();
    }

    @Test
    void comparesPaddingEvenWhenTheAlgorithmNameOmitsIt() {
        // All three ciphers have the same CycloneDX name.
        final TripleDES unknown = new TripleDES(168, new CBC(FIRST), FIRST);
        final TripleDES pkcs5 = new TripleDES(168, new CBC(FIRST), new PKCS5(FIRST), FIRST);
        final TripleDES pkcs7 = new TripleDES(168, new CBC(SECOND), new PKCS7(SECOND), SECOND);
        assertThat(pkcs5.asString()).isEqualTo(unknown.asString()).isEqualTo(pkcs7.asString());

        // Missing padding and the two explicit values give three distinct structures.
        assertThat(unknown.hasSameStructureAs(pkcs5)).isFalse();
        assertThat(pkcs5.hasSameStructureAs(unknown)).isFalse();
        assertThat(pkcs5.hasSameStructureAs(pkcs7)).isFalse();
        assertThat(pkcs7.hasSameStructureAs(unknown)).isFalse();

        // A generic algorithm with the same children compares equally in both directions.
        final Algorithm recast = new Algorithm(pkcs5, BlockCipher.class);
        assertThat(pkcs5.hasSameStructureAs(recast)).isTrue();
        assertThat(recast.hasSameStructureAs(pkcs5)).isTrue();
        assertThat(recast.hasSameStructureAs(pkcs7)).isFalse();
    }
}

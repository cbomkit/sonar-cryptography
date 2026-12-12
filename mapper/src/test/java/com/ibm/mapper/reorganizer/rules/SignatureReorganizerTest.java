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
package com.ibm.mapper.reorganizer.rules;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.ParameterSetIdentifier;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.algorithms.SPHINCSPlus;
import com.ibm.mapper.model.functionality.Sign;
import com.ibm.mapper.model.functionality.Verify;
import com.ibm.mapper.reorganizer.IReorganizerRule;
import com.ibm.mapper.reorganizer.Reorganizer;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.List;
import org.junit.jupiter.api.Test;

class SignatureReorganizerTest {

    private static final DetectionLocation LOCATION =
            new DetectionLocation("testfile", 1, 1, List.of("test"), () -> "Bc");

    @Test
    void movesEveryChildOfAFunctionalityUnderTheSignature() {
        // A Verify with two kinds of children: moving them used to remove entries from the map
        // being iterated, which threw a ConcurrentModificationException.
        final SPHINCSPlus slhDsa = new SPHINCSPlus(LOCATION);
        final Verify verify = new Verify(LOCATION);
        verify.put(new ParameterSetIdentifier("SHA2-128s", LOCATION));
        verify.put(new KeyLength(256, LOCATION));
        slhDsa.put(verify);

        final IReorganizerRule rule =
                SignatureReorganizer.moveNodesFromUnderFunctionalityUnderParent(
                        Verify.class, Signature.class);
        assertThat(rule.match(verify, slhDsa, List.of(slhDsa))).isTrue();
        rule.applyReorganization(verify, slhDsa, List.of(slhDsa));

        assertThat(slhDsa.hasChildOfType(ParameterSetIdentifier.class).map(INode::asString))
                .contains("SHA2-128s");
        assertThat(slhDsa.hasChildOfType(KeyLength.class).map(INode::asString)).contains("256");
        assertThat(slhDsa.hasChildOfType(Verify.class)).containsSame(verify);
        assertThat(verify.getChildren()).isEmpty();
        assertThat(slhDsa.asString()).isEqualTo("SLH-DSA-SHA2-128s");
    }

    @Test
    void movesEveryChildOfASignThroughTheReorganizer() {
        final SPHINCSPlus slhDsa = new SPHINCSPlus(LOCATION);
        final Sign sign = new Sign(LOCATION);
        sign.put(new ParameterSetIdentifier("SHAKE-256f", LOCATION));
        sign.put(new KeyLength(512, LOCATION));
        slhDsa.put(sign);

        final List<INode> roots =
                new Reorganizer(
                                List.of(
                                        SignatureReorganizer
                                                .moveNodesFromUnderFunctionalityUnderParent(
                                                        Sign.class, Signature.class)))
                        .reorganize(List.of(slhDsa));

        assertThat(roots).containsExactly(slhDsa);
        assertThat(slhDsa.asString()).isEqualTo("SLH-DSA-SHAKE-256f");
        assertThat(slhDsa.hasChildOfType(KeyLength.class).map(INode::asString)).contains("512");
        assertThat(sign.getChildren()).isEmpty();
    }

    @Test
    void movesEveryChildOfAFunctionalityUnderTheNamedNode() {
        // The variant Python and Go use had the same loop.
        final SPHINCSPlus slhDsa = new SPHINCSPlus(LOCATION);
        final PrivateKey key = new PrivateKey(slhDsa);
        final Sign sign = new Sign(LOCATION);
        sign.put(new ParameterSetIdentifier("SHA2-192f", LOCATION));
        sign.put(new KeyLength(384, LOCATION));
        key.put(sign);

        final IReorganizerRule rule =
                SignatureReorganizer.moveNodesFromUnderFunctionalityUnderNode(
                        Sign.class, Signature.class);
        assertThat(rule.match(sign, key, List.of(key))).isTrue();
        rule.applyReorganization(sign, key, List.of(key));

        assertThat(slhDsa.hasChildOfType(ParameterSetIdentifier.class).map(INode::asString))
                .contains("SHA2-192f");
        assertThat(slhDsa.hasChildOfType(KeyLength.class).map(INode::asString)).contains("384");
        assertThat(sign.getChildren()).isEmpty();
    }
}

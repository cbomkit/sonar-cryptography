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
package com.ibm.mapper.reorganizer;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.mapper.ITranslator;
import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.EllipticCurve;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.ParameterSetIdentifier;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.algorithms.Ed25519;
import com.ibm.mapper.model.algorithms.EdDSA;
import com.ibm.mapper.model.functionality.Sign;
import com.ibm.mapper.model.functionality.Verify;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/** The parent-and-child merge keeps the more specific class of the two nodes. */
class MergeParentAndChildOfSameKindTest {

    private static final DetectionLocation LOCATION =
            new DetectionLocation("testfile", 1, 1, List.of("test"), () -> "Test");

    private static final IFunctionPerformReorganization MERGE =
            UsualPerformActions.performMergeParentAndChildOfSameKind(Signature.class);

    @Test
    void keepsTheChildWhenItIsTheMoreSpecific() {
        final EdDSA parent = new EdDSA(LOCATION);
        parent.put(new Sign(LOCATION));
        final Ed25519 child = new Ed25519(LOCATION);
        parent.put(child);

        final List<INode> roots = MERGE.apply(parent, null, new ArrayList<>(List.of(parent)));

        assertThat(roots).containsExactly(child);
        assertThat(child.getChildren().get(Sign.class)).isNotNull();
        assertThat(child.getChildren().get(Signature.class)).isNull();
    }

    @Test
    void keepsTheParentWhenItIsAVariantOfTheChild() {
        final Ed25519 parent = new Ed25519(LOCATION);
        parent.put(new Sign(LOCATION));
        final EdDSA child = new EdDSA(LOCATION);
        child.put(new Verify(LOCATION));
        child.put(new ParameterSetIdentifier("from-child", LOCATION));
        child.put(new Oid("0.0", LOCATION));
        parent.put(child);
        final List<INode> roots = new ArrayList<>(List.of(parent));

        assertThat(MERGE.apply(parent, null, roots)).containsExactly(parent);

        assertThat(parent.asString()).isEqualTo("Ed25519");
        assertThat(parent.getChildren().get(Signature.class)).isNull();
        // the child's children are taken over, but the parent's own win on a clash
        assertThat(parent.getChildren().get(Sign.class)).isNotNull();
        assertThat(parent.getChildren().get(Verify.class)).isNotNull();
        assertThat(parent.getChildren().get(ParameterSetIdentifier.class).asString())
                .isEqualTo("from-child");
        assertThat(parent.getChildren().get(Oid.class).asString()).isEqualTo("1.3.101.112");
        assertThat(parent.getChildren().get(EllipticCurve.class)).isNotNull();
    }

    @Test
    void keepsTheParentInPlaceUnderItsOwnParent() {
        final Algorithm grandParent = new Algorithm("Holder", Signature.class, LOCATION);
        final Ed25519 parent = new Ed25519(LOCATION);
        parent.put(new EdDSA(LOCATION));
        grandParent.put(parent);
        final List<INode> roots = List.of(grandParent);

        assertThat(MERGE.apply(parent, grandParent, roots)).isSameAs(roots);
        assertThat(grandParent.getChildren().get(Signature.class)).isSameAs(parent);
        assertThat(parent.getChildren().get(Signature.class)).isNull();
    }

    @Test
    void keepsAPlainAlgorithmChildAsBefore() {
        // a plain Algorithm names no family, so a parent is never a variant of it
        final EdDSA parent = new EdDSA(LOCATION);
        parent.put(new Sign(LOCATION));
        final Algorithm child = new Algorithm(ITranslator.UNKNOWN, Signature.class, LOCATION);
        parent.put(child);

        final List<INode> roots = MERGE.apply(parent, null, new ArrayList<>(List.of(parent)));

        assertThat(roots).containsExactly(child);
        assertThat(child.getChildren().get(Sign.class)).isNotNull();
    }

    @Test
    void keepsTheChildOfTheSameClassAsBefore() {
        final EdDSA parent = new EdDSA(LOCATION);
        parent.put(new Sign(LOCATION));
        final EdDSA child = new EdDSA(LOCATION);
        parent.put(child);

        final List<INode> roots = MERGE.apply(parent, null, new ArrayList<>(List.of(parent)));

        assertThat(roots).containsExactly(child);
        assertThat(child.getChildren().get(Sign.class)).isNotNull();
    }
}

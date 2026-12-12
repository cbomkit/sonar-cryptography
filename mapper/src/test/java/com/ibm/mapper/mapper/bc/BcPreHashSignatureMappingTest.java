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
package com.ibm.mapper.mapper.bc;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.mapper.model.ExtendableOutputFunction;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.NodeOrigin;
import com.ibm.mapper.model.ParameterSetIdentifier;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.algorithms.HashMLDSA;
import com.ibm.mapper.model.algorithms.HashSLHDSA;
import com.ibm.mapper.model.algorithms.MLDSA;
import com.ibm.mapper.model.algorithms.SPHINCSPlus;
import com.ibm.mapper.model.functionality.Sign;
import com.ibm.mapper.reorganizer.rules.SignatureReorganizer;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * Only the HashSLH-DSA and HashML-DSA signers and the pre-hash parameter sets make SLH-DSA and
 * ML-DSA pre-hash, and merging a signer with its key keeps that marker on whichever side it is.
 */
class BcPreHashSignatureMappingTest {

    private static final DetectionLocation LOCATION =
            new DetectionLocation("testfile", 1, 1, List.of("test"), () -> "Bc");

    @Test
    void hashSlhDsaSignerIsPreHash() {
        final INode signer = new BcSignatureMapper().parse("HashSLHDSASigner", LOCATION).get();
        assertThat(signer).isInstanceOf(HashSLHDSA.class);
        assertThat(signer.asString()).isEqualTo("HashSLH-DSA");
        assertThat(signer.getChildren()).isEmpty();
    }

    @Test
    void pureSignersAreNotPreHash() {
        for (String name : List.of("SLHDSASigner", "SPHINCSPlusSigner")) {
            final INode signer = new BcMessageSignerMapper().parse(name, LOCATION).get();
            assertThat(signer).isInstanceOf(SPHINCSPlus.class).isNotInstanceOf(HashSLHDSA.class);
            assertThat(signer.asString()).isEqualTo("SLH-DSA");
        }
    }

    @Test
    void preHashParameterSetIsPreHash() {
        final INode sha2 = new BcParameterMapper().parse("sha2_192s_with_sha512", LOCATION).get();
        assertThat(sha2).isInstanceOf(HashSLHDSA.class);
        assertThat(sha2.asString()).isEqualTo("HashSLH-DSA-SHA2-192s-SHA-512");

        final INode shake =
                new BcParameterMapper().parse("shake_256s_with_shake256", LOCATION).get();
        assertThat(shake).isInstanceOf(HashSLHDSA.class);
        assertThat(shake.asString()).isEqualTo("HashSLH-DSA-SHAKE-256s-SHAKE256");
        assertThat(shake.getChildren().get(ExtendableOutputFunction.class)).isNotNull();
    }

    @Test
    void pureParameterSetIsOnlyAParameterSet() {
        final INode pure = new BcParameterMapper().parse("sha2_128s", LOCATION).get();
        assertThat(pure).isInstanceOf(ParameterSetIdentifier.class);
        assertThat(pure.asString()).isEqualTo("SHA2-128s");
        assertThat(pure.getChildren()).isEmpty();
    }

    @Test
    void mergeKeepsThePreHashParameterSet() {
        // The merge keeps the child, so the parameter-set node marks the merged signer pre-hash
        final INode signer = new BcSignatureMapper().parse("HashSLHDSASigner", LOCATION).get();
        signer.put(new Sign(LOCATION));
        signer.put(new BcParameterMapper().parse("sha2_128f_with_sha256", LOCATION).get());

        final List<INode> roots =
                SignatureReorganizer.MERGE_SIGNATURE_PARENT_AND_CHILD.applyReorganization(
                        signer, null, List.of(signer));

        assertThat(roots).hasSize(1);
        final INode merged = roots.get(0);
        assertThat(merged).isInstanceOf(HashSLHDSA.class);
        assertThat(merged.asString()).isEqualTo("HashSLH-DSA-SHA2-128f-SHA-256");
        assertThat(merged.getChildren().get(Sign.class)).isNotNull();
        assertThat(merged.getChildren().get(MessageDigest.class).asString()).isEqualTo("SHA-256");
    }

    @Test
    void mergeKeepsAPreHashParentOverAPureChild() {
        // No Bouncy Castle path builds this today, but the merge must not drop the marker
        final HashSLHDSA parent = new HashSLHDSA(LOCATION);
        parent.put(new Sign(LOCATION));
        final SPHINCSPlus pureChild = new SPHINCSPlus("SHAKE-192f", LOCATION);
        parent.put(pureChild);

        final List<INode> roots =
                SignatureReorganizer.MERGE_SIGNATURE_PARENT_AND_CHILD.applyReorganization(
                        parent, null, List.of(parent));

        assertThat(roots).hasSize(1);
        final INode merged = roots.get(0);
        assertThat(merged).isInstanceOf(HashSLHDSA.class);
        assertThat(merged.asString()).isEqualTo("HashSLH-DSA-SHAKE-192f");
        assertThat(merged.getChildren().get(Sign.class)).isNotNull();
        assertThat(merged.getChildren().get(Signature.class)).isNull();
        assertThat(merged.getChildren().get(MessageDigest.class)).isNull();
        assertThat(merged.getChildren().get(ExtendableOutputFunction.class)).isNull();
    }

    @Test
    void mergeKeepsAPreHashChildUnderAPureParent() {
        final SPHINCSPlus parent = new SPHINCSPlus(LOCATION);
        parent.put(new Sign(LOCATION));
        parent.put(new BcParameterMapper().parse("shake_128s_with_shake128", LOCATION).get());

        final List<INode> roots =
                SignatureReorganizer.MERGE_SIGNATURE_PARENT_AND_CHILD.applyReorganization(
                        parent, null, List.of(parent));

        assertThat(roots).hasSize(1);
        assertThat(roots.get(0)).isInstanceOf(HashSLHDSA.class);
        assertThat(roots.get(0).asString()).isEqualTo("HashSLH-DSA-SHAKE-128s-SHAKE128");
        assertThat(roots.get(0).getChildren().get(Sign.class)).isNotNull();
    }

    @Test
    void mergeKeepsAPreHashMlDsaParentOverAPureChild() {
        final INode parent = new BcSignatureMapper().parse("HashMLDSASigner", LOCATION).get();
        parent.put(new Sign(LOCATION));
        parent.put(new MLDSA(65, LOCATION));

        final List<INode> roots =
                SignatureReorganizer.MERGE_SIGNATURE_PARENT_AND_CHILD.applyReorganization(
                        parent, null, List.of(parent));

        assertThat(roots).hasSize(1);
        final INode merged = roots.get(0);
        assertThat(merged).isInstanceOf(HashMLDSA.class);
        assertThat(merged.asString()).isEqualTo("HashML-DSA-65");
        assertThat(merged.getChildren().get(Sign.class)).isNotNull();
        assertThat(merged.getChildren().get(MessageDigest.class)).isNull();
    }

    @Test
    void mergeDoesNotMakeAPureSignerPreHash() {
        final INode parent = new BcSignatureMapper().parse("MLDSASigner", LOCATION).get();
        parent.put(new Sign(LOCATION));
        parent.put(new MLDSA(44, LOCATION));

        final List<INode> roots =
                SignatureReorganizer.MERGE_SIGNATURE_PARENT_AND_CHILD.applyReorganization(
                        parent, null, List.of(parent));

        assertThat(roots).hasSize(1);
        assertThat(roots.get(0)).isInstanceOf(MLDSA.class).isNotInstanceOf(HashMLDSA.class);
        assertThat(roots.get(0).asString()).isEqualTo("ML-DSA-44");
    }

    @Test
    void mlDsaSignersAndParameterSets() {
        final INode hashSigner = new BcSignatureMapper().parse("HashMLDSASigner", LOCATION).get();
        assertThat(hashSigner).isInstanceOf(HashMLDSA.class);
        assertThat(hashSigner.asString()).isEqualTo("HashML-DSA");
        assertThat(hashSigner.getChildren()).isEmpty();

        final INode pureSigner = new BcSignatureMapper().parse("MLDSASigner", LOCATION).get();
        assertThat(pureSigner).isInstanceOf(MLDSA.class).isNotInstanceOf(HashMLDSA.class);

        final INode preHashSet =
                new BcParameterMapper().parse("ml_dsa_87_with_sha512", LOCATION).get();
        assertThat(preHashSet).isInstanceOf(HashMLDSA.class);
        assertThat(preHashSet.asString()).isEqualTo("HashML-DSA-87-SHA-512");
        // named by the key, so detected rather than enriched
        assertThat(preHashSet.getChildren().get(MessageDigest.class).getOrigin())
                .isEqualTo(NodeOrigin.DETECTED);

        final INode pureSet = new BcParameterMapper().parse("ml_dsa_65", LOCATION).get();
        assertThat(pureSet).isInstanceOf(ParameterSetIdentifier.class);
        assertThat(pureSet.getChildren()).isEmpty();
    }
}

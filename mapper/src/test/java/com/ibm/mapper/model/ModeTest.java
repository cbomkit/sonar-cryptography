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

import com.ibm.mapper.mapper.jca.JcaModeMapper;
import com.ibm.mapper.model.mode.CCM;
import com.ibm.mapper.model.mode.CFB;
import com.ibm.mapper.model.mode.GCM;
import com.ibm.mapper.model.mode.OFB;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.List;
import org.junit.jupiter.api.Test;

class ModeTest {

    private static final DetectionLocation LOCATION =
            new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");

    @Test
    void aFeedbackWidthIsTheBlockSizeOfTheMode() {
        // CFB8 written as a name, given as a number and given as a block size are one model.
        final Mode named = new JcaModeMapper().parse("CFB8", LOCATION).orElseThrow();
        final CFB constructed = new CFB(8, LOCATION);
        final CFB withBlockSize = new CFB(LOCATION);
        withBlockSize.put(new BlockSize(8, LOCATION));

        for (Mode mode : List.of(named, constructed, withBlockSize)) {
            assertThat(mode).isInstanceOf(CFB.class);
            assertThat(mode.getName()).isEqualTo("CFB");
            assertThat(mode.getBlockSize()).map(BlockSize::getValue).contains(8);
            assertThat(mode.asString()).isEqualTo("CFB8");
        }
    }

    @Test
    void theNameShowsTheFeedbackWidthOnlyWhenOneIsGiven() {
        assertThat(new CFB(LOCATION).asString()).isEqualTo("CFB");
        assertThat(new CFB(1, LOCATION).asString()).isEqualTo("CFB1");
        assertThat(new OFB(LOCATION).asString()).isEqualTo("OFB");
        assertThat(new OFB(64, LOCATION).asString()).isEqualTo("OFB64");
    }

    @Test
    void deepCopyKeepsTheModeAndCopiesItsChildren() {
        final CFB cfb = new CFB(8, LOCATION);
        final INode copy = cfb.deepCopy();
        assertThat(copy).isExactlyInstanceOf(CFB.class);
        assertThat(copy.asString()).isEqualTo("CFB8");

        copy.put(new BlockSize(128, LOCATION));
        assertThat(cfb.asString()).isEqualTo("CFB8");
        assertThat(copy.asString()).isEqualTo("CFB128");

        // a copy is still the mode an enricher recognizes
        assertThat(new GCM(LOCATION).deepCopy()).isExactlyInstanceOf(GCM.class);
        final CCM ccm = new CCM(64, LOCATION);
        final INode ccmCopy = ccm.deepCopy();
        assertThat(ccmCopy).isExactlyInstanceOf(CCM.class);
        assertThat(ccmCopy.asString()).isEqualTo("CCM64");
        assertThat(ccmCopy.getChildren()).isNotSameAs(ccm.getChildren());
    }
}

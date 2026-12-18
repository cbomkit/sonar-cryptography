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

import com.ibm.mapper.model.protocol.TLS;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;

class ProtocolTest {

    /** A simple Protocol subclass to exercise the recast constructor. */
    private static final class TestProtocol extends Protocol {
        TestProtocol(@Nonnull Protocol protocol) {
            super(protocol, TestProtocol.class);
        }
    }

    @Test
    void copiesKeepTheEndpointAndAnIndependentPresentedChain() {
        DetectionLocation location = DetectionLocation.nonFile("192.0.2.1:443");
        String identity = "192.0.2.1:443 sni=a.example.test";
        TLS tls = new TLS(new Version("1.3", location), identity);
        Certificate leaf =
                new Certificate(location, "leaf", null, null, null, null, null, null, null);
        Certificate issuer =
                new Certificate(location, "ca", null, null, null, null, null, null, null);
        tls.put(leaf);
        assertThat(tls.hasChildOfType(Certificate.class)).contains(leaf);
        tls.put(issuer);

        Protocol copy = tls.deepCopy();
        assertThat(copy).isEqualTo(tls).hasSameHashCodeAs(tls);
        assertThat(copy.getIdentity()).contains(identity);
        assertThat(copy.getCertificates()).containsExactly(leaf, issuer);
        assertThat(copy.getCertificates().getFirst()).isNotSameAs(leaf);
        assertThat(copy.getCertificates().getLast()).isNotSameAs(issuer);
        copy.removeChildOfType(Certificate.class);
        assertThat(copy.getCertificates()).isEmpty();
        assertThat(tls)
                .isNotEqualTo(
                        new TLS(new Version("1.3", location), "192.0.2.1:443 sni=b.example.test"));

        Protocol recast = new TestProtocol(tls);
        Certificate root =
                new Certificate(location, "root", null, null, null, null, null, null, null);
        recast.put(root);
        assertThat(recast.getIdentity()).contains(identity);
        assertThat(recast.getCertificates()).containsExactly(leaf, issuer, root);
        assertThat(tls.getCertificates()).containsExactly(leaf, issuer);
    }

    @Test
    void recastConstructor_shouldCopyChildrenMap() {
        DetectionLocation detectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");

        // Create an original protocol with a child
        Protocol original = new Protocol("TLS", detectionLocation);
        Algorithm child = new Algorithm("AES", BlockCipher.class, detectionLocation);
        original.put(child);

        // Recast the protocol
        TestProtocol recast = new TestProtocol(original);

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

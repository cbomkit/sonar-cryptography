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

import com.ibm.mapper.model.algorithms.PBKDF2;
import com.ibm.mapper.model.collections.AssetCollection;
import com.ibm.mapper.model.mode.GCM;
import com.ibm.mapper.model.protocol.TLS;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * The order of the children decides the order of the components in the report. The kinds are
 * classes, whose hash codes differ between runs, so a map ordered by them fails here on almost
 * every run.
 */
class ChildOrderTest {

    private static final DetectionLocation LOCATION =
            new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");

    private static final List<INode> CHILDREN =
            List.of(
                    new SaltLength(128, LOCATION),
                    new PasswordLength(32, LOCATION),
                    new NonceLength(96, LOCATION),
                    new InitializationVectorLength(64, LOCATION),
                    new TagLength(120, LOCATION),
                    new NumberOfIterations(1000, LOCATION),
                    new Seed(48, LOCATION),
                    new Version("1.3", LOCATION));

    static Stream<Named<INode>> nodes() {
        return Stream.of(
                Named.of("algorithm", new PBKDF2(LOCATION)),
                Named.of("key", new SecretKey(LOCATION, null, null)),
                Named.of("property", new KeyLength(256, LOCATION)),
                Named.of("mode", new GCM(LOCATION)),
                Named.of("protocol", new TLS(LOCATION)),
                Named.of("cipher suite", new CipherSuite("suite", LOCATION)),
                Named.of("collection", new AssetCollection(List.of())),
                Named.of("certificate", Certificate.builder(LOCATION).build()),
                Named.of(
                        "configuration",
                        new Configuration("openssl", "openssl.cnf", List.of(), List.of())));
    }

    @ParameterizedTest
    @MethodSource("nodes")
    void childrenKeepTheOrderTheyWereAddedIn(INode node) {
        CHILDREN.forEach(node::put);

        assertKeepsOrder(node);
        assertKeepsOrder(node.deepCopy());
    }

    @Test
    void aNodeOfAnotherKindKeepsTheOrderOfTheChildren() {
        final Algorithm algorithm = new PBKDF2(LOCATION);
        final Key key = new SecretKey(LOCATION, null, null);
        final Protocol protocol = new Protocol("TLS", LOCATION);
        Stream.of(algorithm, key, protocol).forEach(node -> CHILDREN.forEach(node::put));

        assertKeepsOrder(new Algorithm(algorithm, KeyDerivationFunction.class));
        assertKeepsOrder(new PublicKey(key));
        assertKeepsOrder(new Protocol(protocol, TLS.class));
    }

    private static void assertKeepsOrder(INode node) {
        assertThat(node.getChildren().values().stream().map(INode::asString).toList())
                .endsWith(CHILDREN.stream().map(INode::asString).toArray(String[]::new));
    }
}

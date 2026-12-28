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
package com.ibm.mapper.mapper.ssl;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Protocol;
import com.ibm.mapper.model.Version;
import com.ibm.mapper.model.protocol.SSL;
import com.ibm.mapper.model.protocol.TLS;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.List;
import java.util.Optional;
import org.junit.Test;

public class SSLVersionMapperTest {

    @Test
    public void ssl3AliasesKeepTheProtocolFamily() {
        SSLVersionMapper mapper = new SSLVersionMapper();
        DetectionLocation location = new DetectionLocation("Example.java");

        // JSSE spellings share a protocol kind, a canonical name and a numeric version.
        for (String name : List.of("SSLv3", "sslv3.0", "sSlV3")) {
            Protocol protocol = mapper.protocol(name, location);
            assertThat(protocol).isInstanceOf(SSL.class);
            assertThat(protocol.getKind()).isEqualTo(SSL.class);
            assertThat(protocol.asString()).isEqualTo("SSLv3");
            assertThat(protocol.hasChildOfType(Version.class)).map(INode::asString).contains("3.0");
        }

        // A similar name does not select SSL, and the unversioned TLS fallback stays intact.
        assertThat(mapper.parse("SSLv3x", location)).isEmpty();
        assertThat(mapper.protocol("TLS", location)).isInstanceOf(TLS.class);
        assertThat(mapper.protocol("TLS", location).asString()).isEqualTo("TLS");
    }

    @Test
    public void test1() {
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");

        final SSLVersionMapper mapper = new SSLVersionMapper();
        final Optional<? extends INode> version = mapper.parse("TLSv1.2", testDetectionLocation);

        assertThat(version).isPresent();
        assertThat(version.get().is(Version.class)).isTrue();
        assertThat(version.get().asString()).isEqualTo("1.2");
    }

    @Test
    public void test2() {
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");

        final SSLVersionMapper mapper = new SSLVersionMapper();
        final Optional<? extends INode> version = mapper.parse("TLSv1", testDetectionLocation);

        assertThat(version).isPresent();
        assertThat(version.get().is(Version.class)).isTrue();
        assertThat(version.get().asString()).isEqualTo("1.0");
    }

    @Test
    public void test3() {
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");

        final SSLVersionMapper mapper = new SSLVersionMapper();
        final Optional<? extends INode> version = mapper.parse("tlsv1.3", testDetectionLocation);

        assertThat(version).isPresent();
        assertThat(version.get().is(Version.class)).isTrue();
        assertThat(version.get().asString()).isEqualTo("1.3");
    }
}

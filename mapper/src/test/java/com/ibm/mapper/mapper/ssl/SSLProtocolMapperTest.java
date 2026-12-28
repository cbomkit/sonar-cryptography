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
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

class SSLProtocolMapperTest {
    private final SSLProtocolMapper mapper = new SSLProtocolMapper();
    private final DetectionLocation location = new DetectionLocation("Example.java");

    @ParameterizedTest
    @ValueSource(strings = {"SSLv3", "sslv3.0", "sSlV3"})
    void ssl3AliasesKeepTheProtocolFamily(String name) {
        final Protocol protocol = mapper.parse(name, location).orElseThrow();

        // The display name and the numeric version have different spellings.
        assertThat(protocol).isInstanceOf(SSL.class);
        assertThat(protocol.getKind()).isEqualTo(SSL.class);
        assertThat(protocol.asString()).isEqualTo("SSLv3");
        assertThat(protocol.hasChildOfType(Version.class)).map(INode::asString).contains("3.0");
    }

    @ParameterizedTest
    @CsvSource({"TLSv1, 1.0", "TLSv1.0, 1.0", "TLSv1.1, 1.1", "TLSv1.2, 1.2", "tlsv1.3, 1.3"})
    void mapsTlsNamesToVersionedProtocols(String name, String version) {
        final Protocol protocol = mapper.parse(name, location).orElseThrow();

        // The protocol and its version refer to the same source occurrence.
        assertThat(protocol).isInstanceOf(TLS.class);
        assertThat(protocol.asString()).isEqualTo("TLSv" + version);
        assertThat(protocol.getDetectionContext()).isEqualTo(location);
        assertThat(protocol.hasChildOfType(Version.class)).contains(new Version(version, location));
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"TLS", "SSLv3x", "DTLSv1.2", "TLSv1.2x", "unknown"})
    void leavesUnversionedOrUnrecognizedNamesToTheCaller(String name) {
        assertThat(mapper.parse(name, location)).isEmpty();
    }
}

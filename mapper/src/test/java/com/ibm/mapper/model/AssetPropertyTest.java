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
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;

import com.ibm.mapper.model.algorithms.RSA;
import com.ibm.mapper.model.protocol.TLS;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class AssetPropertyTest {
    private static final DetectionLocation LOCATION = new DetectionLocation("ca.pem");

    @ParameterizedTest
    @ValueSource(
            strings = {
                "rootPrograms",
                ":name",
                " :name",
                "ns:",
                "ns: ",
                "ns::name",
                "ns:key/value",
                "cbomkit:library"
            })
    void rejectsInvalidAndReservedNames(String name) {
        IAsset asset = new RSA(LOCATION);
        assertThatIllegalArgumentException().isThrownBy(() -> asset.addProperty(name, "value"));
        assertThat(asset.getProperties()).isEmpty();
    }

    @Test
    void requiresBothNameAndValue() {
        IAsset asset = new RSA(LOCATION);
        assertThatNullPointerException().isThrownBy(() -> asset.addProperty(null, "value"));
        assertThatNullPointerException().isThrownBy(() -> asset.addProperty("example:key", null));
    }

    @Test
    void copiesDistinctPairsWithoutSharingLaterAdditions() {
        List<IAsset> assets =
                List.of(
                        new Certificate(LOCATION, "ca", null, null, null, null, null, null, null),
                        new PublicKey(LOCATION, "DER"),
                        new RSA(LOCATION),
                        new TLS(LOCATION),
                        new CipherSuite("TLS_AES_128_GCM_SHA256", LOCATION),
                        new Unknown(LOCATION));
        String name = "example:scan:data source";
        for (IAsset asset : assets) {
            asset.addProperty(name, "file");
            asset.addProperty(name, "file");
            IAsset copy = (IAsset) asset.deepCopy();
            copy.addProperty(name, "reference");
            assertThat(copy.getProperties())
                    .containsExactly(
                            new AssetProperty(name, "file"), new AssetProperty(name, "reference"));
            assertThat(asset.getProperties()).containsExactly(new AssetProperty(name, "file"));
        }
    }
}

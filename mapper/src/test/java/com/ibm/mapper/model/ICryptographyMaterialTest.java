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
import com.ibm.mapper.model.algorithms.ECDSA;
import com.ibm.mapper.model.material.DigestMaterial;
import com.ibm.mapper.model.material.SignatureMaterial;
import com.ibm.mapper.model.material.TokenMaterial;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.List;
import org.junit.jupiter.api.Test;

class ICryptographyMaterialTest {
    private static final DetectionLocation LOCATION = new DetectionLocation("signed/doc.p7s");

    @Test
    void groupsMaterialOccurrencesWhilePreservingTheirConcreteKinds() {
        var credential = new Credential("API token", "config", 1);
        List<ICryptographyMaterial> materials =
                List.of(
                        new Key(new AES(LOCATION)),
                        new PublicKey(LOCATION, "DER"),
                        new PrivateKey(LOCATION, "PEM"),
                        new SecretKey(new AES(LOCATION)),
                        credential,
                        SignatureMaterial.builder(LOCATION).build(),
                        DigestMaterial.builder(LOCATION).build(),
                        TokenMaterial.builder(LOCATION).build());

        assertThat(materials)
                .allSatisfy(material -> {
                    assertThat(material.is(ICryptographyMaterial.class)).isFalse();
                    assertThat(material.is(material.getClass())).isTrue();
                    assertThat(material.getKind()).isEqualTo(material.getClass());
                    assertThat(material.deepCopy()).isInstanceOf(material.getClass());
                });
        assertThat(credential).isInstanceOf(IProperty.class).isNotInstanceOf(IAsset.class);
    }

    @Test
    void excludesCertificatesAlgorithmsAndParametersEvenWhenReportedAsMaterial() {
        List<INode> nodes =
                List.of(
                        Certificate.builder(LOCATION).build(),
                        new ECDSA(LOCATION),
                        new KeyLength(256, LOCATION),
                        new SaltLength(128, LOCATION),
                        new PasswordLength(128, LOCATION),
                        new InitializationVectorLength(96, LOCATION),
                        new NonceLength(96, LOCATION),
                        new TagLength(128, LOCATION),
                        new Seed(128, LOCATION));

        assertThat(nodes).noneMatch(ICryptographyMaterial.class::isInstance);
    }
}

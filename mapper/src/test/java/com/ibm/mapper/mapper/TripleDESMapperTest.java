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
package com.ibm.mapper.mapper;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.mapper.mapper.bc.BcBlockCipherEngineMapper;
import com.ibm.mapper.mapper.bc.BcWrapperMapper;
import com.ibm.mapper.mapper.jca.JcaCipherMapper;
import com.ibm.mapper.mapper.openssl.OpenSslCipherMapper;
import com.ibm.mapper.mapper.pyca.PycaCipherMapper;
import com.ibm.mapper.mapper.pyca.PycaMacMapper;
import com.ibm.mapper.mapper.ssl.EncryptionAlgorithmMapper;
import com.ibm.mapper.model.BlockCipher;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.IPrimitive;
import com.ibm.mapper.model.KeyWrap;
import com.ibm.mapper.model.Mac;
import com.ibm.mapper.model.algorithms.TripleDES;
import com.ibm.mapper.utils.DetectionLocation;
import org.junit.jupiter.api.Test;

class TripleDESMapperTest {
    private static final DetectionLocation LOCATION = new DetectionLocation("example");

    @Test
    void sharesOneCipherClassAndNamesOnlyKnownParameters() {
        assertMapping(
                new JcaCipherMapper(), "DESede/CBC/PKCS5Padding", BlockCipher.class, "3DES-CBC");
        assertMapping(new OpenSslCipherMapper(), "DES-EDE3-CBC", BlockCipher.class, "3DES-168-CBC");
        assertMapping(new OpenSslCipherMapper(), "DES-EDE-CBC", BlockCipher.class, "3DES-112-CBC");
        assertMapping(new PycaCipherMapper(), "TripleDES", BlockCipher.class, "3DES");
        assertMapping(
                new BcBlockCipherEngineMapper(BlockCipher.class),
                "DESedeEngine",
                BlockCipher.class,
                "3DES");
        assertMapping(
                new EncryptionAlgorithmMapper(), "3DES EDE CBC", BlockCipher.class, "3DES-CBC");
    }

    @Test
    void distinguishesKeyWrapAndMacByPrimitive() {
        assertMapping(new JcaCipherMapper(), "DESedeWrap", KeyWrap.class, "3DES");
        assertMapping(new BcWrapperMapper(), "DESedeWrapEngine", KeyWrap.class, "3DES");
        assertMapping(new PycaMacMapper(), "TripleDES", Mac.class, "3DES");
    }

    private static void assertMapping(
            IMapper mapper, String input, Class<? extends IPrimitive> kind, String name) {
        INode node = mapper.parse(input, LOCATION).orElseThrow();
        assertThat(node).as(input).isExactlyInstanceOf(TripleDES.class);
        assertThat(node.getKind()).as(input).isEqualTo(kind);
        assertThat(node.asString()).as(input).isEqualTo(name);
    }
}

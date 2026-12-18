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
package com.ibm.plugin.translation.translator.contexts;

import com.ibm.engine.model.Algorithm;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.ValueAction;
import com.ibm.engine.model.context.DetectionContext;
import com.ibm.mapper.IContextTranslation;
import com.ibm.mapper.mapper.openssl.OpenSslCipherMapper;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.utils.DetectionLocation;
import com.ibm.plugin.rules.detection.openssl.evp.OpenSslEvpCipher;
import com.sonar.cxx.sslr.api.AstNode;
import java.util.Optional;
import javax.annotation.Nonnull;

public final class CxxCipherContextTranslator implements IContextTranslation<AstNode> {

    private static final OpenSslCipherMapper MAPPER = new OpenSslCipherMapper();

    @Override
    public @Nonnull Optional<INode> translate(
            @Nonnull IValue<AstNode> value,
            @Nonnull DetectionContext detectionContext,
            @Nonnull DetectionLocation detectionLocation) {
        if (detectionLocation.libraryIfAny().filter("openssl"::equals).isEmpty()) {
            return Optional.empty();
        }
        // The cipher a function such as EVP_aes_256_gcm returns.
        if (value instanceof ValueAction<AstNode>) {
            return MAPPER.parseFunction(value.asString(), detectionLocation);
        }
        // A cipher selected by name, which EVP_get_cipherbyname accepts fewer of.
        if (value instanceof Algorithm<AstNode>) {
            final String selection =
                    detectionContext.get(OpenSslEvpCipher.SELECTION).orElse(OpenSslEvpCipher.FETCH);
            return OpenSslEvpCipher.BY_NAME.equals(selection)
                    ? MAPPER.parseByName(value.asString(), detectionLocation)
                    : MAPPER.parse(value.asString(), detectionLocation);
        }
        return Optional.empty();
    }
}

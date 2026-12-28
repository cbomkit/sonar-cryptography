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
package com.ibm.plugin.translation.translator.contexts;

import com.ibm.engine.model.Algorithm;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.ParameterIdentifier;
import com.ibm.engine.model.ValueAction;
import com.ibm.engine.model.context.DetectionContext;
import com.ibm.mapper.IContextTranslation;
import com.ibm.mapper.mapper.openssl.OpenSslMessageDigestMapper;
import com.ibm.mapper.mapper.pyca.PycaDigestMapper;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.functionality.Digest;
import com.ibm.mapper.utils.DetectionLocation;
import com.ibm.plugin.translation.model.Sha512Truncation;
import java.util.Optional;
import javax.annotation.Nonnull;
import org.sonar.plugins.python.api.tree.Tree;

@SuppressWarnings("java:S1301")
public final class PycaDigestContextTranslator implements IContextTranslation<Tree> {

    @Override
    public @Nonnull Optional<INode> translate(
            @Nonnull IValue<Tree> value,
            @Nonnull DetectionContext detectionContext,
            @Nonnull DetectionLocation detectionLocation) {
        if (value instanceof ParameterIdentifier<Tree> option
                && detectionContext.get("preHash").filter("SHA512"::equals).isPresent()) {
            // The truncate option selects a variant; SHA-512 itself still has a 512-bit digest.
            return Sha512Truncation.fromOption(option.asString(), detectionLocation)
                    .map(truncation -> truncation);
        }

        // hashlib.new also accepts digest aliases supplied by the linked OpenSSL provider.
        final Optional<MessageDigest> digest;
        if (value instanceof ParameterIdentifier<Tree> name
                && detectionContext.get("kind").filter("hashlib"::equals).isPresent()) {
            digest =
                    new PycaDigestMapper()
                            .parse(name.asString(), detectionLocation)
                            .or(() ->
                                    new OpenSslMessageDigestMapper()
                                            .parse(name.asString(), detectionLocation));
        } else if (value instanceof ValueAction<Tree> || value instanceof Algorithm) {
            digest = new PycaDigestMapper().parse(value.asString(), detectionLocation);
        } else {
            return Optional.empty();
        }

        // Both forms construct a digest at the call site.
        return digest.map(hash -> {
            hash.put(new Digest(detectionLocation));
            return hash;
        });
    }
}

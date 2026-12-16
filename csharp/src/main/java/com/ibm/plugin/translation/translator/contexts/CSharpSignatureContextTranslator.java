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

import com.ibm.engine.language.csharp.tree.CSharpTree;
import com.ibm.engine.model.Algorithm;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.KeySize;
import com.ibm.engine.model.Padding;
import com.ibm.engine.model.SignatureAction;
import com.ibm.engine.model.context.DetectionContext;
import com.ibm.mapper.IContextTranslation;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.collections.MergeableCollection;
import com.ibm.mapper.model.functionality.Functionality;
import com.ibm.mapper.model.functionality.Sign;
import com.ibm.mapper.model.functionality.Verify;
import com.ibm.mapper.utils.DetectionLocation;
import com.ibm.plugin.rules.detection.dotnet.DotNetPreHash;
import java.util.List;
import java.util.Optional;
import javax.annotation.Nonnull;

/**
 * Translates {@link com.ibm.engine.model.context.SignatureContext} detections for .NET APIs.
 *
 * <p>The signature action carries its digest and, for RSA, its padding. Pre-hash actions are kept
 * distinct until the reorganizer can combine them with the key's parameter set.
 */
public final class CSharpSignatureContextTranslator implements IContextTranslation<CSharpTree> {

    @Override
    public @Nonnull Optional<INode> translate(
            @Nonnull IValue<CSharpTree> value,
            @Nonnull DetectionContext detectionContext,
            @Nonnull DetectionLocation detectionLocation) {

        if (value instanceof SignatureAction<CSharpTree> signatureAction) {
            final Functionality operation =
                    switch (signatureAction.getAction()) {
                        case SIGN -> new Sign(detectionLocation);
                        case VERIFY -> new Verify(detectionLocation);
                    };
            if (signatureAction instanceof DotNetPreHash preHash) {
                DotNetHashAlgorithmNames.parseOid(preHash.getHashAlgorithmOid(), detectionLocation)
                        .ifPresent(operation::put);
                // Keep every call with its own digest, separate from pure Sign/Verify on the key.
                return Optional.of(new MergeableCollection(List.of(operation)));
            }
            return Optional.of(operation);
        } else if (value instanceof Algorithm<?>) {
            // A SignatureMethod URI (DotNetXml), or the HashAlgorithmName of SignData and similar.
            return DotNetXmlAlgorithmUris.signature(value.asString(), detectionLocation)
                    .or(() ->
                            DotNetHashAlgorithmNames.parseAsNode(
                                    value.asString(), detectionLocation));
        } else if (value instanceof Padding<?>) {
            // RSASignaturePadding.Pkcs1 / .Pss, resolved to the bare member name.
            return DotNetPaddingNames.parse(value.asString(), detectionLocation);
        } else if (value instanceof KeySize<?> keySize) {
            return Optional.of(new KeyLength(keySize.getValue(), detectionLocation));
        }

        return Optional.empty();
    }
}

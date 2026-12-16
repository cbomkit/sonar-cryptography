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
package com.ibm.plugin.translation.translator;

import com.ibm.engine.model.IValue;
import com.ibm.engine.model.context.CipherContext;
import com.ibm.engine.model.context.DetectionContext;
import com.ibm.engine.model.context.DigestContext;
import com.ibm.mapper.ITranslator;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.utils.DetectionLocation;
import com.ibm.plugin.translation.translator.contexts.CxxCipherContextTranslator;
import com.ibm.plugin.translation.translator.contexts.CxxDigestContextTranslator;
import com.sonar.cxx.sslr.api.AstNode;
import com.sonar.cxx.sslr.api.Grammar;
import com.sonar.cxx.sslr.api.Token;
import java.util.List;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.sonar.cxx.squidbridge.SquidAstVisitorContext;
import org.sonar.cxx.squidbridge.api.Symbol;
import org.sonar.cxx.squidbridge.checks.SquidCheck;
import org.sonar.cxx.utils.CxxAstNodeHelper;

public final class CxxTranslator
        extends ITranslator<SquidCheck<Grammar>, AstNode, Symbol, SquidAstVisitorContext<Grammar>> {

    @Nonnull
    @Override
    protected Optional<INode> translate(
            @Nonnull final IValue<AstNode> value,
            @Nonnull final DetectionContext detectionValueContext,
            @Nonnull final String filePath) {
        final DetectionLocation detectionLocation = locationOf(value.getLocation(), filePath);
        if (detectionLocation == null) {
            return Optional.empty();
        }

        if (detectionValueContext.is(DigestContext.class)) {
            return new CxxDigestContextTranslator()
                    .translate(value, detectionValueContext, detectionLocation);
        }
        if (detectionValueContext.is(CipherContext.class)) {
            return new CxxCipherContextTranslator()
                    .translate(value, detectionValueContext, detectionLocation);
        }
        return Optional.empty();
    }

    @Override
    protected @Nullable DetectionLocation getDetectionContextFrom(
            @Nonnull AstNode location, @Nullable String library, @Nonnull String filePath) {
        final Token token = location.getToken();
        if (token == null) {
            return null;
        }
        final String functionName = CxxAstNodeHelper.getFunctionCallName(location);
        final List<String> keywords = functionName == null ? List.of() : List.of(functionName);
        return new DetectionLocation(
                filePath, token.getLine(), token.getColumn(), keywords, library);
    }
}

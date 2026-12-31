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

import com.ibm.mapper.mapper.IMapper;
import com.ibm.mapper.model.Protocol;
import com.ibm.mapper.model.Version;
import com.ibm.mapper.model.protocol.SSL;
import com.ibm.mapper.model.protocol.TLS;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/** Maps versioned SSL and TLS names to their respective protocol nodes. */
public final class SSLProtocolMapper implements IMapper {
    private static final Pattern TLS_VERSION =
            Pattern.compile("tlsv(\\d+(?:\\.\\d+)?)", Pattern.CASE_INSENSITIVE);

    @Nonnull
    @Override
    public Optional<Protocol> parse(
            @Nullable String name, @Nonnull DetectionLocation detectionLocation) {
        if (name == null) {
            return Optional.empty();
        }

        // Both spellings refer to SSL 3.0.
        if ("SSLv3".equalsIgnoreCase(name) || "SSLv3.0".equalsIgnoreCase(name)) {
            return Optional.of(new SSL(new Version("3.0", detectionLocation)));
        }

        // Match the whole name so that DTLSv1.2 cannot become TLSv1.2.
        final Matcher matcher = TLS_VERSION.matcher(name);
        if (!matcher.matches()) {
            return Optional.empty();
        }

        // JSSE's TLSv1 denotes TLS 1.0.
        final String number = matcher.group(1);
        return Optional.of(
                new TLS(new Version("1".equals(number) ? "1.0" : number, detectionLocation)));
    }
}

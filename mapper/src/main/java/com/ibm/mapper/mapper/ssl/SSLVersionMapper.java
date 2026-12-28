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
import com.ibm.mapper.model.protocol.TLS;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

public final class SSLVersionMapper implements IMapper {
    private static final Pattern TLS_VERSION =
            Pattern.compile("tlsv(\\d+(?:\\.\\d+)?)", Pattern.CASE_INSENSITIVE);

    /** JSSE accepts both SSL and TLS names. A version alone cannot distinguish the families. */
    @Nonnull
    public Protocol protocol(@Nonnull String name, @Nonnull DetectionLocation location) {
        // Keep the existing unversioned TLS fallback for names without a known version.
        final Optional<Version> version = parse(name, location);
        if (version.isEmpty()) {
            return new TLS(location);
        }

        // CycloneDX has no SSL protocol type, so use its name and an explicit version.
        if (isSsl3(name)) {
            final Protocol ssl = new Protocol("SSLv3", location);
            ssl.put(version.get());
            return ssl;
        }
        return new TLS(version.get());
    }

    private static boolean isSsl3(@Nonnull String name) {
        return "SSLv3".equalsIgnoreCase(name) || "SSLv3.0".equalsIgnoreCase(name);
    }

    @Nonnull
    @Override
    public Optional<Version> parse(
            @Nullable String str, @Nonnull DetectionLocation detectionLocation) {
        if (str == null) {
            return Optional.empty();
        }

        if (isSsl3(str)) {
            return Optional.of(new Version("3.0", detectionLocation));
        }

        // JSSE's TLSv1 denotes TLS 1.0.
        Matcher matcher = TLS_VERSION.matcher(str);
        if (matcher.find()) {
            String number = matcher.group(1);
            if (number.equals("1")) {
                number = "1.0";
            }
            return Optional.of(new Version(number, detectionLocation));
        }
        return Optional.empty();
    }
}

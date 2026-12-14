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
package com.ibm.mapper.mapper.ssl;

import com.ibm.mapper.mapper.IMapper;
import com.ibm.mapper.model.KeyAgreement;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.algorithms.DH;
import com.ibm.mapper.model.algorithms.ECDH;
import com.ibm.mapper.model.algorithms.MLKEM;
import com.ibm.mapper.model.algorithms.X25519;
import com.ibm.mapper.model.algorithms.X448;
import com.ibm.mapper.model.curves.Secp256r1;
import com.ibm.mapper.model.curves.Secp384r1;
import com.ibm.mapper.model.curves.Secp521r1;
import com.ibm.mapper.model.protocol.TLS;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Locale;
import java.util.Optional;
import java.util.stream.Stream;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/** Maps a TLS supported group to the key exchange algorithms that it specifies. */
public final class NamedGroupMapper implements IMapper {

    @Nonnull
    @Override
    public Optional<TLS> parse(@Nullable String group, @Nonnull DetectionLocation source) {
        if (group == null) {
            return Optional.empty();
        }

        // CycloneDX 1.6 has no named-group field. Keep the name on each occurrence so a hybrid
        // can be distinguished from two independently offered algorithms after components merge.
        final DetectionLocation location =
                new DetectionLocation(
                        source.filePath(),
                        source.lineNumber(),
                        source.offSet(),
                        Stream.concat(Stream.of(group), source.keywords().stream()).toList(),
                        source.library(),
                        source.libraryRange());
        final TLS tls = new TLS(location);
        switch (group.toUpperCase(Locale.ROOT)) {
            case "X25519MLKEM768" -> {
                tls.put(new X25519(location));
                tls.put(new MLKEM(768, location));
            }
            case "SECP256R1MLKEM768" -> {
                tls.put(new ECDH(new Secp256r1(location)));
                tls.put(new MLKEM(768, location));
            }
            case "SECP384R1MLKEM1024" -> {
                tls.put(new ECDH(new Secp384r1(location)));
                tls.put(new MLKEM(1024, location));
            }
            case "MLKEM512" -> tls.put(new MLKEM(512, location));
            case "MLKEM768" -> tls.put(new MLKEM(768, location));
            case "MLKEM1024" -> tls.put(new MLKEM(1024, location));
            case "X25519" -> tls.put(new X25519(location));
            case "X448" -> tls.put(new X448(location));
            case "SECP256R1" -> tls.put(new ECDH(new Secp256r1(location)));
            case "SECP384R1" -> tls.put(new ECDH(new Secp384r1(location)));
            case "SECP521R1" -> tls.put(new ECDH(new Secp521r1(location)));
            case "FFDHE2048", "FFDHE3072", "FFDHE4096", "FFDHE6144", "FFDHE8192" -> {
                final DH dh = new DH(KeyAgreement.class, location);
                dh.put(
                        new KeyLength(
                                Integer.parseInt(group.substring("ffdhe".length())), location));
                tls.put(dh);
            }
            default -> {
                return Optional.empty();
            }
        }
        return Optional.of(tls);
    }
}

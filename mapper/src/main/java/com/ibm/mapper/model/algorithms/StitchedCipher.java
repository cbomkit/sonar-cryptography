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
package com.ibm.mapper.model.algorithms;

import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.AuthenticatedEncryption;
import com.ibm.mapper.model.BlockCipher;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.IPrimitive;
import com.ibm.mapper.model.Mac;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.StreamCipher;
import java.util.Optional;
import javax.annotation.Nonnull;

/**
 * <h2>A stitched cipher</h2>
 *
 * <p>A cipher and an HMAC computed in the same pass over the data, as the TLS record layer of TLS
 * 1.0 to 1.2 applies them: MAC-then-encrypt with a key for each. OpenSSL provides such pairs as
 * single ciphers, {@code AES-128-CBC-HMAC-SHA1} ({@code EVP_aes_128_cbc_hmac_sha1}) and the others.
 * The cipher and the HMAC are the children, and the name is OpenSSL's: the cipher's, then {@code
 * HMAC} and the digest, e.g. {@code AES-128-CBC-HMAC-SHA1} or {@code RC4-HMAC-MD5}.
 *
 * <p>OpenSSL authenticates with these ciphers only in the TLS mode that {@code
 * EVP_CTRL_AEAD_TLS1_AAD} selects, and provides the AES ones only where the processor has the AES
 * instructions; {@code EVP_aes_128_cbc_hmac_sha1} returns NULL elsewhere.
 */
public final class StitchedCipher extends Algorithm implements AuthenticatedEncryption {

    public StitchedCipher(@Nonnull Algorithm cipher, @Nonnull HMAC mac) {
        super(name(cipher, mac), AuthenticatedEncryption.class, cipher.getDetectionContext());
        this.put(cipher);
        this.put(mac);
    }

    public StitchedCipher(
            @Nonnull final Class<? extends IPrimitive> asKind, @Nonnull StitchedCipher stitched) {
        super(stitched, asKind);
    }

    /** The cipher of the pair, e.g. AES-128-CBC. */
    @Nonnull
    public Optional<INode> getCipher() {
        return hasChildOfType(BlockCipher.class).or(() -> hasChildOfType(StreamCipher.class));
    }

    /** The HMAC of the pair, e.g. HMAC-SHA-1. */
    @Nonnull
    public Optional<INode> getMac() {
        return hasChildOfType(Mac.class);
    }

    @Nonnull
    @Override
    public String asString() {
        return getName();
    }

    /**
     * The name OpenSSL gives the pair: the cipher's, then {@code HMAC} and the digest as it writes
     * it in these names, e.g. SHA1, SHA256 or MD5.
     */
    @Nonnull
    private static String name(@Nonnull Algorithm cipher, @Nonnull HMAC mac) {
        final StringBuilder name = new StringBuilder(cipher.asString()).append("-HMAC");
        mac.hasChildOfType(MessageDigest.class)
                .ifPresent(digest -> name.append('-').append(digest.asString().replace("-", "")));
        return name.toString();
    }
}

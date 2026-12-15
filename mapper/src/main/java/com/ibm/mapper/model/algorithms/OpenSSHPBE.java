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
import com.ibm.mapper.model.Cipher;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.PasswordBasedEncryption;
import com.ibm.mapper.model.PasswordBasedKeyDerivationFunction;
import javax.annotation.Nonnull;

/**
 * The password-based protection of an <a
 * href="https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.key">OpenSSH private-key
 * container</a>. The container names its cipher and KDF separately. {@code OpenSSH-PBE} is a
 * descriptive prefix, not a registered scheme with an OID.
 *
 * <p>For a container reporting {@code bcrypt} and {@code aes256-ctr}:
 *
 * <pre>{@code
 * var kdf = new BCryptPBKDF(rounds, location);
 * var cipher = new AES(256, new CTR(location), location);
 * var protection = new SecuredBy(new OpenSSHPBE(kdf, cipher));
 * }</pre>
 */
public final class OpenSSHPBE extends Algorithm implements PasswordBasedEncryption {
    private static final String NAME = "OpenSSH-PBE";

    public OpenSSHPBE(@Nonnull BCryptPBKDF kdf, @Nonnull Algorithm cipher) {
        super(NAME, PasswordBasedEncryption.class, kdf.getDetectionContext());
        if (!isCipher(cipher)) {
            throw new IllegalArgumentException("OpenSSH key protection requires a cipher");
        }
        put(kdf);
        put(cipher);
    }

    private static boolean isCipher(@Nonnull INode node) {
        // ChaCha20-Poly1305 is authenticated encryption, a separate primitive from Cipher.
        return node.is(AuthenticatedEncryption.class)
                || Cipher.class.isAssignableFrom(node.getKind());
    }

    @Override
    public @Nonnull String asString() {
        // Components merge by name. Keep each key linked to its own cipher and round count.
        final StringBuilder scheme = new StringBuilder(name);
        getChildren().values().stream()
                .filter(OpenSSHPBE::isCipher)
                .findFirst()
                .ifPresent(cipher -> scheme.append("-").append(cipher.asString()));
        hasChildOfType(PasswordBasedKeyDerivationFunction.class)
                .ifPresent(kdf -> scheme.append("-").append(kdf.asString()));
        return scheme.toString();
    }
}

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
package com.ibm.plugin.rules.detection.pycrypto;

import com.ibm.engine.detection.ResolvedValue;
import com.ibm.engine.model.Algorithm;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.factory.AlgorithmFactory;
import java.util.Optional;
import java.util.Set;
import javax.annotation.Nonnull;
import org.sonar.plugins.python.api.tree.Tree;

/**
 * Creates an {@link Algorithm} when a PyCryptodome call takes a module as an argument.
 *
 * <p>For example, given {@code from Crypto.Hash import SHA256 as D} and {@code HMAC.new(key,
 * digestmod=D)}, the Python engine resolves {@code D} to {@code Crypto.Hash.SHA256}. The rule
 * selects {@link #HASH} for {@code digestmod}, so this factory accepts the package {@code
 * Crypto.Hash} and reports {@code SHA256}. An unrelated {@code custom.SHA256} contributes no digest
 * to the HMAC finding.
 *
 * <p>If the argument is a hash object instead, as in {@code digestmod=D.new()}, the HMAC rule
 * follows the constructor through its dependent hash rules.
 */
public final class PythonCryptoModuleFactory extends AlgorithmFactory<Tree> {
    /**
     * Hash modules passed to parameters such as HMAC's {@code digestmod} and OAEP's {@code
     * hashAlgo}.
     */
    @Nonnull
    public static final PythonCryptoModuleFactory HASH =
            new PythonCryptoModuleFactory(Set.of("Crypto.Hash", "Cryptodome.Hash"));

    /** Cipher modules passed to parameters such as CMAC's {@code ciphermod}. */
    @Nonnull
    public static final PythonCryptoModuleFactory CIPHER =
            new PythonCryptoModuleFactory(Set.of("Crypto.Cipher", "Cryptodome.Cipher"));

    @Nonnull private final Set<String> acceptedPackages;

    private PythonCryptoModuleFactory(@Nonnull Set<String> acceptedPackages) {
        this.acceptedPackages = acceptedPackages;
    }

    @Nonnull
    @Override
    public Optional<IValue<Tree>> apply(@Nonnull ResolvedValue<Object, Tree> resolvedValue) {
        if (!(resolvedValue.value() instanceof String qualifiedName)) {
            return Optional.empty();
        }

        int lastDot = qualifiedName.lastIndexOf('.');
        if (lastDot < 0) {
            return Optional.empty();
        }

        // Match the immediate package: Crypto.Hash.SHA256.new is a function, not a hash module.
        String packageName = qualifiedName.substring(0, lastDot);
        if (!acceptedPackages.contains(packageName)) {
            return Optional.empty();
        }

        String algorithmName = qualifiedName.substring(lastDot + 1);
        return Optional.of(new Algorithm<>(algorithmName, resolvedValue.tree()));
    }
}

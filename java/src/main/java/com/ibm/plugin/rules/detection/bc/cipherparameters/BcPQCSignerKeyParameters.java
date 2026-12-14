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
package com.ibm.plugin.rules.detection.bc.cipherparameters;

import static com.ibm.plugin.rules.detection.bc.cipherparameters.BcParameterSetRules.parameterSetThenKeyBytes;

import com.ibm.engine.model.context.SignatureContext;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.RuleSets;
import com.ibm.engine.rule.version.LibraryVersions;
import java.util.List;
import java.util.stream.Stream;
import javax.annotation.Nonnull;
import org.sonar.plugins.java.api.tree.Tree;

/**
 * Captures the parameter set of the SLH-DSA, MAYO and SNOVA private and public key parameters, so
 * that a signer initialised with one of them reports e.g. {@code SLH-DSA-SHA2-128s}.
 *
 * <p>Every constructor takes the parameter set first and key bytes after it, in counts that vary by
 * class. Bouncy Castle 1.84 also added the SLH-DSA classes under {@code crypto.params}, with a
 * parameter-set type of its own in that package, and 1.86 removed them from {@code pqc.crypto}.
 */
@LibraryVersions(library = "bcprov", note = "every release")
public final class BcPQCSignerKeyParameters extends DetectionRuleSet<Tree> {

    private static final String PQC = "org.bouncycastle.pqc.crypto.";
    private static final String PARAMS = "org.bouncycastle.crypto.params.";

    // the SLH-DSA private key is also built from its seed, PRF, public seed and root
    private static final List<Integer> SLH_DSA_PRIVATE = List.of(1, 4);
    private static final List<Integer> ONE_KEY = List.of(1);

    @LibraryVersions(
            library = "bcprov",
            since = "1.79",
            until = "1.86",
            note = "removed from pqc.crypto.slhdsa")
    static final class From179Until186 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return slhDsa(PQC + "slhdsa.");
        }
    }

    @LibraryVersions(library = "bcprov", since = "1.81", note = "added")
    static final class Since181 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            final String mayo = PQC + "mayo.MayoParameters";
            final String snova = PQC + "snova.SnovaParameters";
            return Stream.of(
                            rules(PQC + "mayo.MayoPrivateKeyParameters", mayo, ONE_KEY),
                            rules(PQC + "mayo.MayoPublicKeyParameters", mayo, ONE_KEY),
                            rules(PQC + "snova.SnovaPrivateKeyParameters", snova, ONE_KEY),
                            rules(PQC + "snova.SnovaPublicKeyParameters", snova, ONE_KEY))
                    .flatMap(List::stream)
                    .toList();
        }
    }

    @LibraryVersions(library = "bcprov", since = "1.84", note = "copied to crypto.params")
    static final class Since184 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return slhDsa(PARAMS);
        }
    }

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return Stream.of(From179Until186.class, Since181.class, Since184.class)
                .flatMap(set -> RuleSets.rulesOf(set).stream())
                .toList();
    }

    /** The SLH-DSA private and public key parameters in {@code pkg}. */
    @Nonnull
    private static List<IDetectionRule<Tree>> slhDsa(@Nonnull String pkg) {
        final String parameterSet = pkg + "SLHDSAParameters";
        return Stream.of(
                        rules(pkg + "SLHDSAPrivateKeyParameters", parameterSet, SLH_DSA_PRIVATE),
                        rules(pkg + "SLHDSAPublicKeyParameters", parameterSet, ONE_KEY))
                .flatMap(List::stream)
                .toList();
    }

    @Nonnull
    private static List<IDetectionRule<Tree>> rules(
            @Nonnull String type,
            @Nonnull String parameterSetType,
            @Nonnull List<Integer> keyByteArrayCounts) {
        return parameterSetThenKeyBytes(
                type, parameterSetType, new SignatureContext(), keyByteArrayCounts);
    }
}

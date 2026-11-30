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
package com.ibm.plugin.rules.detection.pydicom;

import com.ibm.engine.detection.MethodMatcher;
import com.ibm.engine.model.context.DigestContext;
import com.ibm.engine.model.factory.AlgorithmFactory;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import java.util.List;
import javax.annotation.Nonnull;
import org.sonar.plugins.python.api.tree.Tree;

/**
 * Detection rules for pydicom, the DICOM file library for Python.
 *
 * <p>pydicom reads and writes datasets and performs one cryptographic operation on behalf of its
 * caller: {@code pydicom.uid.generate_uid(prefix, entropy_srcs)} appends to the prefix a SHA-512
 * hash of the joined {@code entropy_srcs}. It is used to remap UIDs deterministically, which is why
 * it shows up in de-identification code. The hash happens exactly when {@code entropy_srcs} is
 * given and {@code prefix} is not {@code None}; without {@code entropy_srcs} the suffix comes from
 * {@code secrets.randbelow}, and with {@code prefix=None} from {@code uuid.uuid4}.
 *
 * <p>The rule reports SHA-512 only where both are certain: {@code entropy_srcs} must certainly hold
 * a list (a non-empty literal, or a local bound once to one), and {@code prefix} must be absent or
 * certainly a string, which the translation checks ({@code PydicomUidTranslator}). The DICOM
 * security profile tags pydicom exposes ({@code MACAlgorithm}, {@code EncryptedAttributesSequence})
 * are dictionary entries, not operations, and are not reported.
 */
@SuppressWarnings("java:S1192")
public final class Pydicom extends DetectionRuleSet<Tree> {

    // generate_uid(prefix=PYDICOM_ROOT_UID, entropy_srcs=None)
    private static final IDetectionRule<Tree> GENERATE_UID =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("pydicom.uid")
                    .forMethods("generate_uid")
                    .withOptionalNamedMethodParameter("prefix", MethodMatcher.ANY)
                    .withOptionalNamedMethodParameter("entropy_srcs", MethodMatcher.ANY)
                    .shouldBeDetectedAs(new AlgorithmFactory<>("SHA512"))
                    .buildForContext(new DigestContext())
                    .inBundle(() -> "Pydicom")
                    .withoutDependingDetectionRules();

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return List.of(GENERATE_UID);
    }
}

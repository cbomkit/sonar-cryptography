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
package com.ibm.plugin.rules.detection.bc.passwordhash;

import static com.ibm.engine.detection.MethodMatcher.ANY;

import com.ibm.engine.model.Size;
import com.ibm.engine.model.context.KeyContext;
import com.ibm.engine.model.factory.KeySizeFactory;
import com.ibm.engine.model.factory.ParameterIdentifierFactory;
import com.ibm.engine.model.factory.SaltSizeFactory;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.engine.rule.version.LibraryVersions;
import java.util.List;
import java.util.Map;
import javax.annotation.Nonnull;
import org.sonar.plugins.java.api.tree.Tree;

/**
 * Detects the Bouncy Castle password hashes: scrypt, bcrypt and Argon2.
 *
 * <p>scrypt and bcrypt are static one-shot calls, so the call is the finding. Argon2 is configured
 * through {@code Argon2Parameters.Builder}, whose constructor argument picks the variant; the
 * builder is reported because it is where the algorithm is chosen, and an {@code
 * Argon2BytesGenerator} carries nothing of its own.
 */
@LibraryVersions(library = "bcprov", note = "every release")
public final class BcPasswordHash extends DetectionRuleSet<Tree> {

    private static final String GENERATORS = "org.bouncycastle.crypto.generators.";
    private static final String ARGON2_BUILDER =
            "org.bouncycastle.crypto.params.Argon2Parameters$Builder";

    private static final Map<String, String> PASSWORD_HASH = Map.of("kind", "PASSWORD_HASH");

    // SCrypt.generate(byte[] P, byte[] S, int N, int r, int p, int dkLen)
    private static final IDetectionRule<Tree> SCRYPT =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes(GENERATORS + "SCrypt")
                    .forMethods("generate")
                    .shouldBeDetectedAs(new ValueActionFactory<>("SCrypt"))
                    .withMethodParameter("byte[]")
                    .withMethodParameter("byte[]")
                    .shouldBeDetectedAs(new SaltSizeFactory<>(Size.UnitType.BYTE))
                    .asChildOfParameterWithId(-1)
                    .withMethodParameter("int")
                    .withMethodParameter("int")
                    .withMethodParameter("int")
                    .withMethodParameter("int")
                    .shouldBeDetectedAs(new KeySizeFactory<>(Size.UnitType.BYTE))
                    .asChildOfParameterWithId(-1)
                    .buildForContext(new KeyContext(PASSWORD_HASH))
                    .inBundle(() -> "Bc")
                    .withoutDependingDetectionRules();

    // BCrypt.generate(byte[] password, byte[] salt, int cost)
    private static final IDetectionRule<Tree> BCRYPT =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes(GENERATORS + "BCrypt")
                    .forMethods("generate")
                    .shouldBeDetectedAs(new ValueActionFactory<>("BCrypt"))
                    .withMethodParameter("byte[]")
                    .withMethodParameter("byte[]")
                    .withMethodParameter("int")
                    .shouldBeDetectedAs(new ParameterIdentifierFactory<>())
                    .asChildOfParameterWithId(-1)
                    .buildForContext(new KeyContext(PASSWORD_HASH))
                    .inBundle(() -> "Bc")
                    .withoutDependingDetectionRules();

    // OpenBSDBCrypt.generate(char[] | byte[] password, byte[] salt, int cost)
    private static final IDetectionRule<Tree> OPENBSD_BCRYPT =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes(GENERATORS + "OpenBSDBCrypt")
                    .forMethods("generate")
                    .shouldBeDetectedAs(new ValueActionFactory<>("OpenBSDBCrypt"))
                    .withMethodParameter(ANY)
                    .withMethodParameter("byte[]")
                    .withMethodParameter("int")
                    .shouldBeDetectedAs(new ParameterIdentifierFactory<>())
                    .asChildOfParameterWithId(-1)
                    .buildForContext(new KeyContext(PASSWORD_HASH))
                    .inBundle(() -> "Bc")
                    .withoutDependingDetectionRules();

    // OpenBSDBCrypt.generate(String version, char[] | byte[] password, byte[] salt, int cost)
    private static final IDetectionRule<Tree> OPENBSD_BCRYPT_WITH_VERSION =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes(GENERATORS + "OpenBSDBCrypt")
                    .forMethods("generate")
                    .shouldBeDetectedAs(new ValueActionFactory<>("OpenBSDBCrypt"))
                    .withMethodParameter("java.lang.String")
                    .withMethodParameter(ANY)
                    .withMethodParameter("byte[]")
                    .withMethodParameter("int")
                    .shouldBeDetectedAs(new ParameterIdentifierFactory<>())
                    .asChildOfParameterWithId(-1)
                    .buildForContext(new KeyContext(PASSWORD_HASH))
                    .inBundle(() -> "Bc")
                    .withoutDependingDetectionRules();

    // OpenBSDBCrypt.checkPassword(String bcryptString, char[] | byte[] password): the cost is
    // inside the stored hash, which is not known statically
    private static final IDetectionRule<Tree> OPENBSD_BCRYPT_CHECK =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes(GENERATORS + "OpenBSDBCrypt")
                    .forMethods("checkPassword")
                    .shouldBeDetectedAs(new ValueActionFactory<>("OpenBSDBCrypt"))
                    .withAnyParameters()
                    .buildForContext(new KeyContext(PASSWORD_HASH))
                    .inBundle(() -> "Bc")
                    .withoutDependingDetectionRules();

    // new Argon2Parameters.Builder(int type)
    private static final IDetectionRule<Tree> ARGON2 =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes(ARGON2_BUILDER)
                    .forConstructor()
                    .shouldBeDetectedAs(new ValueActionFactory<>("Argon2"))
                    .withMethodParameter("int")
                    .shouldBeDetectedAs(new ParameterIdentifierFactory<>())
                    .asChildOfParameterWithId(-1)
                    .buildForContext(new KeyContext(Map.of("kind", "ARGON2")))
                    .inBundle(() -> "Bc")
                    .withoutDependingDetectionRules();

    // new Argon2Parameters.Builder(), which selects Argon2i
    private static final IDetectionRule<Tree> ARGON2_DEFAULT =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes(ARGON2_BUILDER)
                    .forConstructor()
                    .shouldBeDetectedAs(new ValueActionFactory<>("Argon2[i]"))
                    .withoutParameters()
                    .buildForContext(new KeyContext(Map.of("kind", "ARGON2")))
                    .inBundle(() -> "Bc")
                    .withoutDependingDetectionRules();

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return List.of(
                SCRYPT,
                BCRYPT,
                OPENBSD_BCRYPT,
                OPENBSD_BCRYPT_WITH_VERSION,
                OPENBSD_BCRYPT_CHECK,
                ARGON2,
                ARGON2_DEFAULT);
    }
}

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
package com.ibm.plugin;

import com.ibm.plugin.rules.PythonInventoryRule;
import com.ibm.plugin.rules.PythonNoMD5UseRule;
import com.ibm.plugin.rules.PythonReviewNistP256Rule;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import javax.annotation.Nonnull;
import org.sonar.plugins.python.api.PythonCheck;

public final class PythonRuleList {

    private PythonRuleList() {}

    public static @Nonnull List<Class<?>> getChecks() {
        List<Class<? extends PythonCheck>> checks = new ArrayList<>();
        checks.addAll(getPythonChecks());
        checks.addAll(getPythonTestChecks());
        return Collections.unmodifiableList(checks);
    }

    /** These rules are going to target MAIN code only */
    public static @Nonnull List<Class<? extends PythonCheck>> getPythonChecks() {
        return List.of(
                PythonInventoryRule.class,
                PythonNoMD5UseRule.class,
                PythonReviewNistP256Rule.class);
    }

    /** These rules are going to target TEST code only */
    public static List<Class<? extends PythonCheck>> getPythonTestChecks() {
        return List.of();
    }
}

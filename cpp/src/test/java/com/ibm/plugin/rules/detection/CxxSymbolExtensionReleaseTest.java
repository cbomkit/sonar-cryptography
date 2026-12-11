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
package com.ibm.plugin.rules.detection;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

import com.ibm.plugin.CxxAggregator;
import com.ibm.plugin.CxxVerifier;
import com.ibm.plugin.rules.CxxInventoryRule;
import com.sonar.cxx.sslr.api.Grammar;
import java.lang.reflect.Field;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.sonar.cxx.squidbridge.SquidAstVisitorContext;

class CxxSymbolExtensionReleaseTest {
    @AfterEach
    void resetAggregator() {
        CxxAggregator.reset();
    }

    @Test
    void destroyRemovesEachCheckAndThenTheContext() throws ReflectiveOperationException {
        // Both checks belong to one scan and must retire independently.
        SquidAstVisitorContext<Grammar> context = mock(SquidAstVisitorContext.class);
        var first = new CxxInventoryRule();
        var second = new CxxInventoryRule();
        first.setContext(context);
        second.setContext(context);
        first.init();
        second.init();

        try {
            // The first destroy drops its strong reference while preserving the remaining check.
            Object entry = registry().get(context);
            first.destroy();
            assertThat(registry().get(context)).isSameAs(entry);
            Set<?> registered = registeredRules(entry);
            assertThat(registered).hasSize(1);
            assertThat(registered.contains(first)).isFalse();
            assertThat(registered.contains(second)).isTrue();

            // The final destroy removes the context itself and can safely be repeated.
            second.destroy();
            assertThat(registry().containsKey(context)).isFalse();
            second.destroy();
            assertThat(registry().containsKey(context)).isFalse();
        } finally {
            first.destroy();
            second.destroy();
        }
    }

    @Test
    void repeatedScansLeaveNoRegisteredContexts() throws ReflectiveOperationException {
        // Observe the actual scanner lifecycle with multiple checks in each scan.
        int initialContexts = registry().size();
        for (int scan = 0; scan < 3; scan++) {
            var first = new CxxInventoryRule();
            var second = new CxxInventoryRule();
            CxxVerifier.verifyWithChecks(
                    "rules/detection/CxxBaseDetectionRuleSharedSymbolsTestFile.cc",
                    List.of(first, second));

            // Registry removal is deterministic, even while the test still holds both checks.
            assertThat(registry().containsKey(first.getContext())).isFalse();
            assertThat(registry()).hasSize(initialContexts);
            CxxAggregator.reset();
        }
    }

    private static Map<?, ?> registry() throws ReflectiveOperationException {
        Field field = CxxSymbolExtensionRelease.class.getDeclaredField("BY_CONTEXT");
        field.setAccessible(true);
        return (Map<?, ?>) field.get(null);
    }

    private static Set<?> registeredRules(Object entry) throws ReflectiveOperationException {
        Field field = CxxSymbolExtensionRelease.class.getDeclaredField("registeredRules");
        field.setAccessible(true);
        return (Set<?>) field.get(entry);
    }
}

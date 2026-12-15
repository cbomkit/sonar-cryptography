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
package com.ibm.engine.callstack;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.ibm.engine.detection.IType;
import com.ibm.engine.detection.MatchContext;
import com.ibm.engine.detection.MethodMatcher;
import com.ibm.engine.hooks.IMethodInvocationHook;
import com.ibm.engine.hooks.MethodInvocationHookWithParameterResolvement;
import com.ibm.engine.hooks.MethodInvocationHookWithReturnResolvement;
import com.ibm.engine.language.ILanguageSupport;
import com.ibm.engine.language.ILanguageTranslation;
import com.ibm.engine.rule.Parameter;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.sonar.api.batch.fs.InputFile;

class CallTargetReplayTest {
    private static final List<String> TARGETS = List.of("factory", "make_cipher");
    private final MatchContext context = MatchContext.createForHookContext();
    private final IType owner = "Library"::equals;
    private final List<IType> parameters = List.of("String"::equals);
    private final ILanguageSupport<Object, String, Object, Object> support = mock();
    private final ILanguageTranslation<String> translation = mock();
    private final Parameter<String> parameter = mock();
    private final IMethodInvocationHook<Object, String, Object, Object> parameterHook =
            new MethodInvocationHookWithParameterResolvement<>(
                    "definition", "name", parameter, context);
    private final IMethodInvocationHook<Object, String, Object, Object> returnHook =
            new MethodInvocationHookWithReturnResolvement<>("definition", parameter, context);
    private final DetachedScanContext<Object, String> caller =
            new DetachedScanContext<>(mock(InputFile.class), "caller.cpp", null, null);
    private final CallStackAgent<Object, String, Object, Object> agent =
            new CallStackAgent<>(support);
    private final List<CallContext<Object, String>> observed = new ArrayList<>();

    @Test
    void replaysIndirectCallOnceBeforeAndAfterLeavingCallerFile() {
        // Record two rule visits to the same call in the first file.
        when(support.translation()).thenReturn(translation);
        when(translation.getMethodNames(context, "factory(name)")).thenReturn(TARGETS);
        when(translation.getInvokedObjectTypeString(context, "factory(name)"))
                .thenReturn(Optional.of(owner));
        when(translation.getMethodParameterTypes(context, "factory(name)")).thenReturn(parameters);
        var snapshot = new DetachedCall<>(owner, TARGETS, parameters, List.of(), caller);
        var live = new RetainedCall<>("factory(name)", caller, snapshot);
        agent.subscribe(observed::add);
        agent.addCall("factory(name)", caller, callTargetNames -> snapshot);
        agent.addCall("factory(name)", caller, callTargetNames -> snapshot);
        assertThat(observed).containsExactly(live);

        // A hook in the wrapper can find the live call by its secondary name.
        assertHookMatches(live);

        // Once the file is detached, replay uses the same match keys and the caller's publisher.
        agent.detachCallsForFile(caller.getInputFile());
        assertThat(agent.callContextStats()).isEqualTo(new CallContextStats(0, 1, 1, 1));
        assertHookMatches(snapshot);
        assertThat(snapshot.publisher().getFilePath()).isEqualTo("caller.cpp");
    }

    @Test
    void leavingOneFileOnlyDetachesItsCallsWithSnapshots() {
        // Interleave two callers of the same method in the same bucket.
        var otherFile = mock(InputFile.class);
        var otherCaller =
                spy(new DetachedScanContext<Object, String>(otherFile, "other.cpp", null, null));
        var firstSnapshot = new DetachedCall<>(owner, TARGETS, parameters, List.of(), caller);
        var lastSnapshot =
                new DetachedCall<>(
                        owner,
                        TARGETS,
                        parameters,
                        List.of(new ArgSnapshot<String>(0, List.of())),
                        caller);
        var otherSnapshot = new DetachedCall<>(owner, TARGETS, parameters, List.of(), otherCaller);
        when(support.translation()).thenReturn(translation);
        for (String site : List.of("first", "other", "live", "last")) {
            when(translation.getMethodNames(context, site)).thenReturn(TARGETS);
            when(translation.getInvokedObjectTypeString(context, site))
                    .thenReturn(Optional.of(owner));
            when(translation.getMethodParameterTypes(context, site)).thenReturn(parameters);
        }
        agent.addCall("first", caller, names -> firstSnapshot);
        agent.addCall("other", otherCaller, names -> otherSnapshot);
        agent.addCall("live", caller, null);
        agent.addCall("last", caller, names -> lastSnapshot);

        // Neither finishing this file nor repeating cleanup should consult the other caller.
        clearInvocations(otherCaller);
        agent.detachCallsForFile(caller.getInputFile());
        agent.detachCallsForFile(caller.getInputFile());
        verify(otherCaller, never()).getInputFile();
        assertThat(agent.callContextStats()).isEqualTo(new CallContextStats(2, 2, 4, 1));

        // Replay through the secondary target name to verify the original slots and publishers.
        agent.subscribe(observed::add);
        when(support.createMethodMatcherBasedOn("definition"))
                .thenReturn(new MethodMatcher<>("Library", "make_cipher", List.of("String")));
        agent.onNewHookSubscription(parameterHook, mock());
        var live = new RetainedCall<>("live", caller, null);
        assertThat(observed)
                .containsExactly(
                        firstSnapshot,
                        new RetainedCall<>("other", otherCaller, otherSnapshot),
                        live,
                        lastSnapshot);

        // The second file detaches independently, and the site without a snapshot remains live.
        observed.clear();
        agent.detachCallsForFile(otherFile);
        agent.onNewHookSubscription(parameterHook, mock());
        assertThat(observed).containsExactly(firstSnapshot, otherSnapshot, live, lastSnapshot);
    }

    @Test
    void retainedCallsWithoutSnapshotsAreIndexedByEveryResolvedName() {
        // Collect direct and indirect calls, including a different target in the same bucket.
        when(support.translation()).thenReturn(translation);
        var sites =
                Map.of(
                        "first",
                        TARGETS,
                        "second",
                        TARGETS,
                        "direct",
                        List.of("make_cipher"),
                        "other",
                        List.of("factory", "make_digest"));
        for (var entry : sites.entrySet()) {
            var site = entry.getKey();
            when(translation.getMethodNames(context, site)).thenReturn(entry.getValue());
            when(translation.getInvokedObjectTypeString(context, site))
                    .thenReturn(Optional.of(owner));
            when(translation.getMethodParameterTypes(context, site)).thenReturn(parameters);
            agent.addCall(site, caller, null);
        }

        // Replay a hook registered after the caller sites have been recorded.
        agent.subscribe(observed::add);
        when(support.createMethodMatcherBasedOn("definition"))
                .thenReturn(new MethodMatcher<>("Library", "make_cipher", List.of("String")));
        agent.onNewHookSubscription(parameterHook, mock());
        assertThat(observed)
                .extracting(CallContext::tree)
                .containsExactlyInAnyOrder("first", "second", "direct");
    }

    private void assertHookMatches(CallContext<Object, String> call) {
        // Named, wildcard and multi-name queries should each deliver the call only once.
        for (var hook : List.of(parameterHook, returnHook)) {
            for (String[] names :
                    List.of(
                            new String[] {"make_cipher"},
                            new String[] {"factory"},
                            new String[] {"*"},
                            TARGETS.toArray(String[]::new))) {
                when(support.createMethodMatcherBasedOn("definition"))
                        .thenReturn(
                                new MethodMatcher<>(
                                        new String[] {"Library"}, names, List.of("String")));
                assertThat(hook.isInvocationOn(call, support)).isTrue();
                observed.clear();
                agent.onNewHookSubscription(hook, mock());
                assertThat(observed).containsExactly(call);
            }

            // A possible target still needs to satisfy the complete call signature.
            for (var mismatch :
                    List.of(
                            new MethodMatcher<String>("Library", "unrelated", List.of("String")),
                            new MethodMatcher<String>("Other", "make_cipher", List.of("String")),
                            new MethodMatcher<String>("Library", "make_cipher", List.of("int")))) {
                when(support.createMethodMatcherBasedOn("definition")).thenReturn(mismatch);
                assertThat(hook.isInvocationOn(call, support)).isFalse();
                observed.clear();
                agent.onNewHookSubscription(hook, mock());
                assertThat(observed).isEmpty();
            }
        }
    }
}

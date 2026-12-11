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
package com.ibm.engine.callstack;

import com.ibm.engine.detection.MatchContext;
import com.ibm.engine.detection.MethodMatcher;
import com.ibm.engine.hooks.IHook;
import com.ibm.engine.hooks.IHookDetectionObserver;
import com.ibm.engine.language.ILanguageSupport;
import com.ibm.engine.language.IScanContext;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Iterator;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.function.Consumer;
import javax.annotation.Nonnull;
import org.sonar.api.batch.fs.InputFile;

public class CallStackAgent<R, T, S, P> implements INewHookSubscription<R, T, S, P> {
    @Nonnull
    private final ConcurrentMap<String, List<CallContext<R, T>>> invokedCallStack =
            new ConcurrentHashMap<>();

    // Secondary names point to the primary buckets so each call is detached and replayed once.
    private final ConcurrentMap<String, Set<String>> secondaryTargets = new ConcurrentHashMap<>();

    @Nonnull private final List<Consumer<CallContext<R, T>>> listeners = new ArrayList<>();
    @Nonnull private final ILanguageSupport<R, T, S, P> languageSupport;

    public CallStackAgent(@Nonnull ILanguageSupport<R, T, S, P> languageSupport) {
        this.languageSupport = languageSupport;
    }

    public void addCall(@Nonnull T tree, @Nonnull IScanContext<R, T> scanContext) {
        add(new RetainedCall<>(tree, scanContext, null));
    }

    /**
     * Detaches the just-analyzed file's still-retained calls: each {@link RetainedCall} for {@code
     * inputFile} that carries a pre-built {@link RetainedCall#detachedForm()} is replaced by that
     * tree-free form, so the file's AST becomes garbage-collectable while cross-file matching
     * continues from the snapshot. Same-file detections have already fired (with the live context)
     * before this runs, so their SonarQube issues are unaffected.
     */
    public void detachCallsForFile(@Nonnull InputFile inputFile) {
        for (List<CallContext<R, T>> bucket : invokedCallStack.values()) {
            for (int i = 0; i < bucket.size(); i++) {
                if (bucket.get(i) instanceof RetainedCall<R, T> retained
                        && retained.detachedForm() != null
                        && inputFile.equals(retained.publisher().getInputFile())) {
                    bucket.set(i, retained.detachedForm());
                }
            }
        }
    }

    /** Read-only snapshot of the recorded-call population (retained-with-tree vs. detached). */
    @Nonnull
    public CallContextStats callContextStats() {
        return CallContextStats.from(invokedCallStack.values());
    }

    /** Records a call (retained or detached) and notifies live hook subscriptions. */
    public void add(@Nonnull CallContext<R, T> callContext) {
        // Store each call once under its first resolved target.
        final List<String> names = targetNames(callContext);
        if (names.isEmpty() || !addedToCallContext(names.getFirst(), callContext)) {
            return;
        }

        // Index the other targets before notifying listeners that may install a hook immediately.
        final String primary = names.getFirst();
        for (int i = 1; i < names.size(); i++) {
            String name = names.get(i);
            if (!primary.equals(name)) {
                secondaryTargets
                        .computeIfAbsent(name, ignored -> ConcurrentHashMap.newKeySet())
                        .add(primary);
            }
        }
        this.notify(callContext);
    }

    private List<String> targetNames(@Nonnull CallContext<R, T> call) {
        // A prepared snapshot already contains the names that will survive detachment.
        if (call instanceof DetachedCall<R, T> detached) {
            return detached.methodNames();
        }
        RetainedCall<R, T> retained = (RetainedCall<R, T>) call;
        if (retained.detachedForm() != null) {
            return retained.detachedForm().methodNames();
        }

        // Retained calls without a snapshot use the live translation, including enum references.
        var context = MatchContext.createForHookContext();
        var translation = languageSupport.translation();
        var names = translation.getMethodNames(context, retained.tree());
        return names.isEmpty()
                ? translation
                        .getEnumClassName(context, retained.tree())
                        .map(List::of)
                        .orElseGet(List::of)
                : names;
    }

    public void subscribe(@Nonnull Consumer<CallContext<R, T>> listener) {
        listeners.add(listener);
    }

    public void unsubscribe(@Nonnull Consumer<CallContext<R, T>> listener) {
        listeners.remove(listener);
    }

    public void notify(@Nonnull CallContext<R, T> callContext) {
        // Walk the live list by index because callbacks can change subscriptions during dispatch.
        for (int i = 0; i < listeners.size(); i++) {
            listeners.get(i).accept(callContext);
        }
    }

    @Override
    public void onNewHookSubscription(
            @Nonnull IHook<R, T, S, P> hook,
            @Nonnull IHookDetectionObserver<R, T, S, P> hookDetectionObserver) {
        // Build the matcher for the new hook before looking through recorded calls.
        final MethodMatcher<T> methodMatcher =
                languageSupport.createMethodMatcherBasedOn(hook.hookValue());
        if (methodMatcher == null) {
            return;
        }

        // Collect matching calls before dispatch because callbacks can modify the call stack.
        final List<CallContext<R, T>> stackCalls = new ArrayList<>();
        final Iterator<List<CallContext<R, T>>> iterator = bucketsToScan(methodMatcher).iterator();
        while (iterator.hasNext()) {
            final List<CallContext<R, T>> callContexts = iterator.next();
            final Iterator<CallContext<R, T>> callContextIterator = callContexts.iterator();
            while (callContextIterator.hasNext()) {
                final CallContext<R, T> callContext = callContextIterator.next();
                if (matches(methodMatcher, callContext, hook)) {
                    stackCalls.add(callContext);
                }
            }
        }

        // Replay the calls to the live listeners in the order they were collected.
        final Iterator<CallContext<R, T>> callContextIterator = stackCalls.iterator();
        while (callContextIterator.hasNext()) {
            final CallContext<R, T> callContext = callContextIterator.next();
            for (int i = 0; i < listeners.size(); i++) {
                listeners.get(i).accept(callContext);
            }
        }
    }

    @Nonnull
    private Collection<List<CallContext<R, T>>> bucketsToScan(@Nonnull MethodMatcher<T> matcher) {
        // A broad matcher visits each primary bucket exactly once.
        List<String> names = matcher.getMethodNamesSerializable();
        if (names.size() != 1 || MethodMatcher.ANY.equals(names.getFirst())) {
            return invokedCallStack.values();
        }

        // A named hook checks direct calls and any buckets containing indirect calls to it.
        String name = names.getFirst();
        var direct = invokedCallStack.get(name);
        var primaryNames = secondaryTargets.get(name);
        if (primaryNames == null) {
            return direct == null ? List.of() : List.of(direct);
        }
        List<List<CallContext<R, T>>> buckets = new ArrayList<>();
        if (direct != null) {
            buckets.add(direct);
        }
        for (String primary : primaryNames) {
            buckets.add(invokedCallStack.get(primary));
        }
        return buckets;
    }

    private boolean matches(
            @Nonnull MethodMatcher<T> methodMatcher,
            @Nonnull CallContext<R, T> callContext,
            @Nonnull IHook<R, T, S, P> hook) {
        if (callContext instanceof DetachedCall<R, T> detached) {
            return detached.isMatchedBy(methodMatcher);
        }
        final T tree = callContext.tree();
        return tree != null
                && methodMatcher.match(tree, languageSupport.translation(), hook.matchContext());
    }

    private boolean addedToCallContext(String key, @Nonnull CallContext<R, T> callContext) {
        final T tree = callContext.tree();
        final boolean[] added = {true};
        invokedCallStack.compute(
                key,
                (k, v) -> {
                    final List<CallContext<R, T>> callContexts =
                            (v == null) ? new ArrayList<>() : v;
                    if (tree != null) {
                        for (CallContext<R, T> existing : callContexts) {
                            if (tree.equals(existing.tree())) {
                                added[0] = false;
                                return callContexts;
                            }
                        }
                    }
                    callContexts.add(callContext);
                    return callContexts;
                });
        return added[0];
    }
}

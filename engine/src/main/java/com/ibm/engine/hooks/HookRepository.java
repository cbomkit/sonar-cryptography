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
package com.ibm.engine.hooks;

import com.ibm.engine.callstack.CallContext;
import com.ibm.engine.detection.Handler;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import javax.annotation.Nonnull;

public class HookRepository<R, T, S, P> {
    @Nonnull private final Set<IHook<R, T, S, P>> hookSet = ConcurrentHashMap.newKeySet();

    @Nonnull private final Handler<R, T, S, P> handler;

    public HookRepository(@Nonnull Handler<R, T, S, P> handler) {
        this.handler = handler;

        // Match registered hooks whenever a recorded call is delivered.
        this.handler.subscribeToCallStackAgent(this::update);
    }

    public boolean add(@Nonnull IHook<R, T, S, P> hook) {
        return hookSet.add(hook);
    }

    public boolean delete(@Nonnull IHook<R, T, S, P> hook) {
        return hookSet.remove(hook);
    }

    /** Matches a recorded call against registered hooks and reports any matches. */
    public void update(@Nonnull final CallContext<R, T> callContext) {
        hookSet.stream()
                .filter(hook -> hook.isInvocationOn(callContext, handler.getLanguageSupport()))
                .forEach(hook -> handler.notifyAllHookDetectionObservers(callContext, hook));
    }
}

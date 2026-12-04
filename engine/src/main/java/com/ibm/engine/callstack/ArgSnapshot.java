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

import java.util.List;
import java.util.Objects;
import javax.annotation.Nonnull;

/**
 * Tree-free snapshot of one argument of a detached recorded call: the value(s) it resolved to at
 * record time (while the file was still live) plus, for each, an AST-free location to report on.
 */
public record ArgSnapshot<T>(int index, @Nonnull List<ResolvedSnapshotValue<? extends T>> values) {

    /** A resolved value and its concrete detached location, such as a language's saved token. */
    public record ResolvedSnapshotValue<L extends DetachedLocation>(
            @Nonnull Object value, @Nonnull L location) {
        public ResolvedSnapshotValue {
            Objects.requireNonNull(location, "location");
        }
    }
}

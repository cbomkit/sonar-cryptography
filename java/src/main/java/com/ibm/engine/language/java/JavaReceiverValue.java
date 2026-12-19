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
package com.ibm.engine.language.java;

import com.ibm.engine.model.factory.IActionFactory;
import com.ibm.engine.model.factory.IValueFactory;
import com.ibm.engine.model.factory.ValueActionFactory;
import javax.annotation.Nonnull;
import org.sonar.plugins.java.api.tree.Tree;

/**
 * Declares a value shared by three rules for {@code receiver.method(argument)}. The receiver's
 * constructor supplies a value, the method associates it with its sole argument, and the argument's
 * producer reports the value if all uses agree. Only the producer reports a finding.
 *
 * <p>Share one declaration across the rules. It holds no scan state.
 */
public final class JavaReceiverValue {
    @Nonnull final IValueFactory<Tree> factory;

    public JavaReceiverValue(@Nonnull IValueFactory<Tree> factory) {
        this.factory = factory;
    }

    /** Read the single value captured by this zero-based parameter or its direct dependencies. */
    @Nonnull
    public IActionFactory<Tree> fromParameter(int index) {
        return new Source(this, index);
    }

    /** Associate the receiver with the argument of a one-argument instance method. */
    @Nonnull
    public IActionFactory<Tree> onInvocation() {
        return new Use(this);
    }

    /** Report the producer once, even if no receiver value can be established. */
    @Nonnull
    public IActionFactory<Tree> forArgument(@Nonnull String action) {
        return new Producer(this, action);
    }

    static final class Source extends ValueActionFactory<Tree> {
        final JavaReceiverValue declaration;
        final int index;

        Source(JavaReceiverValue declaration, int index) {
            super("receiver");
            this.declaration = declaration;
            this.index = index;
        }
    }

    static final class Use extends ValueActionFactory<Tree> {
        final JavaReceiverValue declaration;

        Use(JavaReceiverValue declaration) {
            super("invocation");
            this.declaration = declaration;
        }
    }

    static final class Producer extends ValueActionFactory<Tree> {
        final JavaReceiverValue declaration;

        Producer(JavaReceiverValue declaration, String action) {
            super(action);
            this.declaration = declaration;
        }
    }
}

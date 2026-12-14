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
package com.ibm.engine.rule.version;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Declares the library or platform a {@link com.ibm.engine.rule.DetectionRuleSet} is for, and which
 * of its releases the set targets. This is the one place a rule's library is declared: the engine
 * selects rules by it, translators and enrichers dispatch on it, and the CBOM records it.
 *
 * <p>Every rule set that declares rules carries it. Without bounds, the rule set targets every
 * release, which is right for APIs that have not changed. Add bounds where the classes exist only
 * in some releases: a class added in a release, moved to another package, or removed.
 *
 * <p>Set {@link #platform()} for an API the runtime provides rather than a dependency, such as the
 * JDK's JCA or Go's standard library. A selection that lists library releases runs a library's rule
 * sets only if it lists the library, and a platform's unless it lists the platform with a release
 * outside the set's range.
 *
 * <p>The range is half-open, {@code [since, until)}. {@code since} is the first release that has
 * the API, {@code until} the first release that no longer has it under the names the rule set
 * matches. Leave a bound empty for an open range. Set {@code until} only once a release has removed
 * or moved the API, and leave it empty while the newest release still has it: a bound then records
 * a past change, and never has to be raised when the library publishes a release. Record why the
 * range is what it is in {@link #note()}, e.g. {@code "moved to pqc.legacy"}.
 *
 * <pre>{@code
 * @LibraryVersions(library = "bcprov", since = "1.84", note = "copied to crypto.signers")
 * static final class Since184 extends DetectionRuleSet<Tree> { ... }
 *
 * @LibraryVersions(library = "jdk", platform = true, note = "every release")
 * public final class JcaCipherGetInstance extends DetectionRuleSet<Tree> { ... }
 * }</pre>
 */
@Documented
@Retention(RetentionPolicy.RUNTIME)
@Target(ElementType.TYPE)
public @interface LibraryVersions {

    /**
     * The library or platform, as a stable id: the package-manager name of a library, such as
     * {@code bcprov}, {@code cryptography} or {@code golang.org/x/crypto}, or the name of a
     * platform, such as {@code jdk} or {@code go}.
     */
    String library();

    /**
     * Whether {@link #library()} is a platform the runtime provides, whose rules run under any
     * selection that does not name it.
     */
    boolean platform() default false;

    /** First release that has the API, inclusive. Empty for no lower bound. */
    String since() default "";

    /** First release that no longer has the API, exclusive. Empty for no upper bound. */
    String until() default "";

    /** Why the API is limited to this range, e.g. {@code "added"} or {@code "moved to X"}. */
    String note() default "";
}

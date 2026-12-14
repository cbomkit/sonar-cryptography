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
package org.pqca.utils;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import org.pqca.scanning.Language;

/**
 * Every language a test class needs, e.g. a test that scans Java and Python sources, or a Python
 * test that selects a Java library.
 *
 * <p>A library build that omits any of them leaves the class out of compilation, since it could not
 * compile or pass without them. {@code src/build/assemble-languages.groovy} reads the annotation
 * from the source before anything is compiled. Write it at the start of a line with qualified
 * constants, e.g. {@code @RequiresLanguages({Language.JAVA, Language.PYTHON})}. The build fails for
 * one it cannot read.
 */
@Documented
@Retention(RetentionPolicy.SOURCE)
@Target(ElementType.TYPE)
public @interface RequiresLanguages {
    Language[] value();
}

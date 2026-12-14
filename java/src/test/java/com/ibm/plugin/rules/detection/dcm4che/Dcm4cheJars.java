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
package com.ibm.plugin.rules.detection.dcm4che;

import com.ibm.plugin.TestJars;
import java.io.File;
import java.util.Collection;
import java.util.List;

/**
 * The dcm4che jars the verifier needs on the classpath.
 *
 * <p>Like every test jar they are fetched at build time and verified by {@link TestJars}. dcm4che
 * has one more reason not to be checked in: it is MPL 1.1 / GPL 2.0 / LGPL 2.1, and a copy in this
 * Apache-2.0 repository would be redistribution of an MPL-covered binary, which carries a
 * source-availability obligation. Fetching it from {@code maven.dcm4che.org} means the developer
 * and CI obtain it from dcm4che and this project redistributes nothing.
 */
public final class Dcm4cheJars {

    private Dcm4cheJars() {
        // utility
    }

    private static final String VERSION = "5.35.2";

    /** {@code dcm4che-core} comes along because {@code Connection} refers to it. */
    public static final Collection<File> dcm4che5352Jars =
            List.of(
                    TestJars.jar("dcm4che-net-" + VERSION + ".jar"),
                    TestJars.jar("dcm4che-core-" + VERSION + ".jar"));

    public static final Collection<File> latestJars = dcm4che5352Jars;
}

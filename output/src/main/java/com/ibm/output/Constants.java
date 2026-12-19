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
package com.ibm.output;

import java.io.IOException;
import java.io.InputStream;
import java.util.Properties;
import javax.annotation.Nonnull;

public final class Constants {

    private Constants() {
        // nothing
    }

    public static final String SCANNER_NAME = "Sonar Cryptography Plugin";
    public static final String SCANNER_VENDOR = "PQCA";
    public static final String SCANNER_VERSION = scannerVersion();

    @Nonnull
    private static String scannerVersion() {
        // The plugin and the library supply this resource; the standalone output module does not.
        try (InputStream stream = Constants.class.getResourceAsStream("/plugin.properties")) {
            if (stream != null) {
                final Properties properties = new Properties();
                properties.load(stream);
                return properties.getProperty("plugin.version", "0.0.0");
            }
        } catch (IOException | IllegalArgumentException e) {
            // Use the same fallback as for a missing resource.
        }
        return "0.0.0";
    }
}

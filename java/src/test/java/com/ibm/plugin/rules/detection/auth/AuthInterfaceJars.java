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
package com.ibm.plugin.rules.detection.auth;

import com.ibm.plugin.TestJars;
import java.io.File;
import java.util.List;

public class AuthInterfaceJars {
    // Pinned API jars let the analyzer resolve each library's authentication calls and arguments.
    // They are fetched at build time and verified by TestJars, so resolution is deterministic and
    // independent of whatever Maven happens to place on the test runtime classpath.
    public static final List<File> jars =
            List.of(
                    TestJars.jar("jjwt-api-0.12.6.jar"),
                    TestJars.jar("jakarta.servlet-api-6.0.0.jar"),
                    TestJars.jar("nimbus-jose-jwt-9.40.jar"),
                    TestJars.jar("java-jwt-4.4.0.jar"),
                    TestJars.jar("spring-security-oauth2-jose-6.3.3.jar"),
                    TestJars.jar("spring-security-oauth2-core-6.3.3.jar"),
                    TestJars.jar("spring-security-oauth2-resource-server-6.3.3.jar"),
                    TestJars.jar("oauth2-oidc-sdk-11.13.jar"),
                    TestJars.jar("opensaml-xmlsec-api-4.3.2.jar"),
                    TestJars.jar("opensaml-security-api-4.3.2.jar"),
                    TestJars.jar("opensaml-core-4.3.2.jar"),
                    TestJars.jar("opensaml-saml-impl-4.3.2.jar"),
                    TestJars.jar("spring-security-saml2-service-provider-6.3.3.jar"),
                    TestJars.jar("spring-security-core-6.3.3.jar"),
                    TestJars.jar("javax.servlet-api-4.0.1.jar"),
                    TestJars.jar("jakarta.ws.rs-api-3.1.0.jar"),
                    TestJars.jar("javax.ws.rs-api-2.1.1.jar"),
                    TestJars.jar("spring-security-web-6.3.3.jar"),
                    TestJars.jar("pac4j-http-5.7.7.jar"),
                    TestJars.jar("pac4j-core-5.7.7.jar"));
}

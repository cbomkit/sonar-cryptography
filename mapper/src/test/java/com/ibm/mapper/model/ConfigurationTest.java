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
package com.ibm.mapper.model;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import com.ibm.mapper.model.Configuration.Setting;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class ConfigurationTest {
    private static final String PATH = "etc/nginx/nginx.conf";

    @Test
    void qualifiesAKeyByItsScopesOutermostFirst() {
        assertThat(
                        new Setting(List.of("http", "server"), "ssl_protocols", "TLSv1.3")
                                .qualifiedKey())
                .isEqualTo("http:server:ssl_protocols");
        assertThat(new Setting(List.of(), "jdk.tls.disabledAlgorithms", "SSLv3").qualifiedKey())
                .isEqualTo("jdk.tls.disabledAlgorithms");
    }

    @Test
    void escapesNamesSoDifferentScopesNeverShareAQualifiedKey() {
        // Apache scopes contain colons, which would otherwise read as a scope boundary.
        Setting oneScope = new Setting(List.of("VirtualHost *:443"), "SSLProtocol", "all");
        Setting twoScopes = new Setting(List.of("VirtualHost *", "443"), "SSLProtocol", "all");
        assertThat(oneScope.qualifiedKey()).isEqualTo("VirtualHost *\\:443:SSLProtocol");
        assertThat(twoScopes.qualifiedKey()).isEqualTo("VirtualHost *:443:SSLProtocol");

        // An escaped backslash cannot be mistaken for the escape of the following colon.
        assertThat(new Setting(List.of("a\\"), "b", "x").qualifiedKey())
                .isNotEqualTo(new Setting(List.of(), "a:b", "x").qualifiedKey())
                .isEqualTo("a\\\\:b");
    }

    @Test
    void locatesAssetsAtTheSettingsLineAndQualifiedKey() {
        DetectionLocation location =
                new Setting(List.of("http"), "ssl_ciphers", "HIGH", 7).locationIn("./" + PATH);
        assertThat(location.filePath()).isEqualTo(PATH);
        assertThat(location.lineNumber()).isEqualTo(7);
        assertThat(location.offSet()).isNull();
        assertThat(location.keywords()).containsExactly("http:ssl_ciphers");

        // Without a line the asset is located at the file alone.
        assertThat(
                        new Setting(List.of("http"), "ssl_ciphers", "HIGH")
                                .locationIn(PATH)
                                .lineNumber())
                .isNull();
    }

    @Test
    void keepsTheFormatFileAndSettingsAsSupplied() {
        List<String> scope = new ArrayList<>(List.of("http"));
        List<Setting> settings = new ArrayList<>(List.of(new Setting(scope, "ssl_protocols", "")));
        Configuration configuration = new Configuration("nginx", "./" + PATH, settings, List.of());
        scope.add("server");
        settings.clear();

        // Later changes to the caller's lists do not reach the node.
        assertThat(configuration.getFormat()).isEqualTo("nginx");
        assertThat(configuration.asString()).isEqualTo(PATH);
        assertThat(configuration.getSettings())
                .containsExactly(new Setting(List.of("http"), "ssl_protocols", ""));
        assertThat(configuration.getAssets()).isEmpty();
    }

    @Test
    void distinguishesConfigurationsByFormat() {
        Configuration nginx = new Configuration("nginx", PATH, List.of(), List.of());
        assertThat(nginx).isEqualTo(new Configuration("nginx", PATH, List.of(), List.of()));
        assertThat(nginx).isNotEqualTo(new Configuration("openssl", PATH, List.of(), List.of()));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "OpenSSL", "open ssl", "nginx:", ".nginx", "a--b"})
    void rejectsAFormatThatIsNoLowerCaseLabel(String format) {
        assertThatIllegalArgumentException()
                .isThrownBy(() -> new Configuration(format, PATH, List.of(), List.of()));
    }

    @Test
    void rejectsBlankNamesAndLinesBeforeTheFirst() {
        assertThatIllegalArgumentException()
                .isThrownBy(() -> new Setting(List.of(" "), "ssl_protocols", "x"));
        assertThatIllegalArgumentException().isThrownBy(() -> new Setting(List.of(), "", "x"));
        assertThatIllegalArgumentException()
                .isThrownBy(() -> new Setting(List.of(), "ssl_protocols", "x", 0));
    }
}

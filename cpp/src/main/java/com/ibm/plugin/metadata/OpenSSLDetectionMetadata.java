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
package com.ibm.plugin.metadata;

/**
 * Metadata exchanged by OpenSSL detection rules and C++ translators.
 *
 * <p>Rules use {@link #KIND} in a detection context to describe the role of its values. Translators
 * interpret that role within the context type. The setting constants identify actions whose
 * dependent parameters supply a digest. These names belong to the detection/translation contract,
 * so neither side needs to depend on the other's implementation.
 */
public final class OpenSSLDetectionMetadata {

    /** Detection-context property describing the role of the captured values. */
    public static final String KIND = "kind";

    /** A digest context containing the digest used by MGF1. */
    public static final String MGF1_KIND = "MGF1";

    /** A digest context containing the digest used by RSA-OAEP. */
    public static final String OAEP_KIND = "OAEP";

    /** A signature context containing the signature's digest name. */
    public static final String DIGEST_NAME_KIND = "DIGEST_NAME";

    /** A signature context containing the name of the digest used by MGF1. */
    public static final String MGF1_DIGEST_NAME_KIND = "MGF1_DIGEST_NAME";

    /** An algorithm-parameter context containing the numeric block-padding enable flag. */
    public static final String PADDING_FLAG_KIND = "PADDING_FLAG";

    /** A cipher context whose key size comes from a legacy key-setup call. */
    public static final String LEGACY_CIPHER_KIND = "LEGACY";

    /** A key context describing a key imported from raw bytes. */
    public static final String RAW_KEY_KIND = "RAW_KEY";

    /** A key-agreement context containing key encapsulation mechanism names. */
    public static final String KEM_KIND = "KEM";

    /** A key-agreement context containing HPKE suites. */
    public static final String HPKE_KIND = "HPKE";

    /** An algorithm-parameter action whose dependent digest configures RSA-OAEP. */
    public static final String OAEP_SETTING = "OAEP";

    /** An algorithm-parameter action whose dependent digest configures MGF1. */
    public static final String MGF1_SETTING = "MGF1";

    private OpenSSLDetectionMetadata() {}
}

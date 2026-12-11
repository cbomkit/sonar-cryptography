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
package com.ibm.mapper.mapper.bc;

import com.ibm.mapper.mapper.IMapper;
import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.EllipticCurveAlgorithm;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyAgreement;
import com.ibm.mapper.model.KeyEncapsulationMechanism;
import com.ibm.mapper.model.PublicKeyEncryption;
import com.ibm.mapper.model.Unknown;
import com.ibm.mapper.model.algorithms.BIKE;
import com.ibm.mapper.model.algorithms.ClassicMcEliece;
import com.ibm.mapper.model.algorithms.CramerShoup;
import com.ibm.mapper.model.algorithms.DH;
import com.ibm.mapper.model.algorithms.DSA;
import com.ibm.mapper.model.algorithms.DSTU4145;
import com.ibm.mapper.model.algorithms.Dilithium;
import com.ibm.mapper.model.algorithms.ECCSI;
import com.ibm.mapper.model.algorithms.Ed25519;
import com.ibm.mapper.model.algorithms.Ed448;
import com.ibm.mapper.model.algorithms.ElGamal;
import com.ibm.mapper.model.algorithms.Falcon;
import com.ibm.mapper.model.algorithms.FrodoKEM;
import com.ibm.mapper.model.algorithms.GMSS;
import com.ibm.mapper.model.algorithms.GeMSS;
import com.ibm.mapper.model.algorithms.HQC;
import com.ibm.mapper.model.algorithms.HSS;
import com.ibm.mapper.model.algorithms.LMS;
import com.ibm.mapper.model.algorithms.MAYO;
import com.ibm.mapper.model.algorithms.MLDSA;
import com.ibm.mapper.model.algorithms.MLKEM;
import com.ibm.mapper.model.algorithms.McEliece;
import com.ibm.mapper.model.algorithms.NaccacheStern;
import com.ibm.mapper.model.algorithms.NewHope;
import com.ibm.mapper.model.algorithms.Picnic;
import com.ibm.mapper.model.algorithms.QTESLA;
import com.ibm.mapper.model.algorithms.RSA;
import com.ibm.mapper.model.algorithms.Rainbow;
import com.ibm.mapper.model.algorithms.SABER;
import com.ibm.mapper.model.algorithms.SM2;
import com.ibm.mapper.model.algorithms.SNOVA;
import com.ibm.mapper.model.algorithms.SPHINCS;
import com.ibm.mapper.model.algorithms.SPHINCSPlus;
import com.ibm.mapper.model.algorithms.X25519;
import com.ibm.mapper.model.algorithms.X448;
import com.ibm.mapper.model.algorithms.XMSS;
import com.ibm.mapper.model.algorithms.XMSSMT;
import com.ibm.mapper.model.algorithms.XWing;
import com.ibm.mapper.model.algorithms.gost.GOSTR341094;
import com.ibm.mapper.model.algorithms.kyber.Kyber;
import com.ibm.mapper.model.algorithms.ntru.NTRU;
import com.ibm.mapper.model.algorithms.ntru.NTRUEncrypt;
import com.ibm.mapper.model.algorithms.ntru.NTRULPrime;
import com.ibm.mapper.model.algorithms.ntru.NTRUSign;
import com.ibm.mapper.model.algorithms.ntru.StreamlinedNTRUPrime;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/**
 * Maps the class name of a Bouncy Castle {@code AsymmetricCipherKeyPairGenerator} to the algorithm
 * whose key pair it generates.
 *
 * <p>Each generator is tied to one algorithm, so the primitive follows from the class. The
 * exceptions are the generators whose keys several algorithms share: {@code ECKeyPairGenerator}
 * keys serve ECDSA, ECDH and ECIES alike and are reported as the generic {@code EC} algorithm, and
 * {@code DHKeyPairGenerator} keys are reported as FFDH key agreement.
 */
public final class BcKeyPairGeneratorMapper implements IMapper {

    @Override
    @Nonnull
    public Optional<? extends INode> parse(
            @Nullable String str, @Nonnull DetectionLocation detectionLocation) {
        if (str == null) {
            return Optional.empty();
        }
        return map(str, detectionLocation);
    }

    @Nonnull
    @SuppressWarnings("java:S1479")
    private Optional<? extends INode> map(
            @Nonnull String generator, @Nonnull DetectionLocation detectionLocation) {
        return switch (generator) {
            // classical
            case "RSAKeyPairGenerator" ->
                    Optional.of(new RSA(PublicKeyEncryption.class, detectionLocation));
            case "DSAKeyPairGenerator" -> Optional.of(new DSA(detectionLocation));
            case "DHKeyPairGenerator", "DHBasicKeyPairGenerator" ->
                    Optional.of(new DH(KeyAgreement.class, detectionLocation));
            case "ECKeyPairGenerator" -> Optional.of(new EllipticCurveAlgorithm(detectionLocation));
            case "ElGamalKeyPairGenerator" -> Optional.of(new ElGamal(detectionLocation));
            case "NaccacheSternKeyPairGenerator" ->
                    Optional.of(new NaccacheStern(detectionLocation));
            case "Ed25519KeyPairGenerator" -> Optional.of(new Ed25519(detectionLocation));
            case "Ed448KeyPairGenerator" -> Optional.of(new Ed448(detectionLocation));
            case "X25519KeyPairGenerator" -> Optional.of(new X25519(detectionLocation));
            case "X448KeyPairGenerator" -> Optional.of(new X448(detectionLocation));
            case "SM2KeyPairGenerator" -> Optional.of(new SM2(detectionLocation));
            case "DSTU4145KeyPairGenerator" -> Optional.of(new DSTU4145(detectionLocation));
            case "GOST3410KeyPairGenerator" -> Optional.of(new GOSTR341094(detectionLocation));
            case "CramerShoupKeyPairGenerator" -> Optional.of(new CramerShoup(detectionLocation));
            case "ECCSIKeyPairGenerator" -> Optional.of(new ECCSI(detectionLocation));
            // post-quantum signatures
            case "MLDSAKeyPairGenerator" -> Optional.of(new MLDSA(detectionLocation));
            case "SLHDSAKeyPairGenerator" -> Optional.of(new SPHINCSPlus(detectionLocation));
            case "SPHINCSPlusKeyPairGenerator" -> Optional.of(new SPHINCSPlus(detectionLocation));
            case "SPHINCS256KeyPairGenerator" -> Optional.of(new SPHINCS(256, detectionLocation));
            case "DilithiumKeyPairGenerator" -> Optional.of(new Dilithium(detectionLocation));
            case "FalconKeyPairGenerator" -> Optional.of(new Falcon(detectionLocation));
            case "LMSKeyPairGenerator" -> Optional.of(new LMS(detectionLocation));
            case "HSSKeyPairGenerator" -> Optional.of(new HSS(detectionLocation));
            case "XMSSKeyPairGenerator" -> Optional.of(new XMSS(detectionLocation));
            case "XMSSMTKeyPairGenerator" -> Optional.of(new XMSSMT(detectionLocation));
            case "PicnicKeyPairGenerator" -> Optional.of(new Picnic(detectionLocation));
            case "RainbowKeyPairGenerator" -> Optional.of(new Rainbow(detectionLocation));
            case "GeMSSKeyPairGenerator" -> Optional.of(new GeMSS(detectionLocation));
            case "GMSSKeyPairGenerator" -> Optional.of(new GMSS(detectionLocation));
            case "QTESLAKeyPairGenerator" -> Optional.of(new QTESLA(detectionLocation));
            case "MayoKeyPairGenerator" -> Optional.of(new MAYO(detectionLocation));
            case "SnovaKeyPairGenerator" -> Optional.of(new SNOVA(detectionLocation));
            case "NTRUSigningKeyPairGenerator" -> Optional.of(new NTRUSign(detectionLocation));
            // post-quantum key encapsulation and encryption
            case "MLKEMKeyPairGenerator" -> Optional.of(new MLKEM(detectionLocation));
            case "KyberKeyPairGenerator" -> Optional.of(new Kyber(detectionLocation));
            case "XWingKeyPairGenerator" -> Optional.of(new XWing(detectionLocation));
            case "BIKEKeyPairGenerator" -> Optional.of(new BIKE(detectionLocation));
            case "CMCEKeyPairGenerator" -> Optional.of(new ClassicMcEliece(detectionLocation));
            case "FrodoKeyPairGenerator", "FrodoKEMKeyPairGenerator" ->
                    Optional.of(new FrodoKEM(detectionLocation));
            case "HQCKeyPairGenerator" ->
                    Optional.of(new HQC(KeyEncapsulationMechanism.class, detectionLocation));
            case "NTRUKeyPairGenerator" -> Optional.of(new NTRU(detectionLocation));
            case "NTRULPRimeKeyPairGenerator" -> Optional.of(new NTRULPrime(detectionLocation));
            case "SNTRUPrimeKeyPairGenerator" ->
                    Optional.of(new StreamlinedNTRUPrime(detectionLocation));
            case "SABERKeyPairGenerator" -> Optional.of(new SABER(detectionLocation));
            case "NTRUEncryptionKeyPairGenerator" ->
                    Optional.of(new NTRUEncrypt(detectionLocation));
            case "NHKeyPairGenerator" -> Optional.of(new NewHope(detectionLocation));
            case "McElieceKeyPairGenerator", "McElieceCCA2KeyPairGenerator" ->
                    Optional.of(new McEliece(detectionLocation));
            default -> {
                final Algorithm algorithm =
                        new Algorithm(generator, Unknown.class, detectionLocation);
                algorithm.put(new Unknown(detectionLocation));
                yield Optional.of(algorithm);
            }
        };
    }
}

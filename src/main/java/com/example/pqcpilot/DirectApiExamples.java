package com.example.pqcpilot;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.net.ssl.SSLContext;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.generators.RSAKeyPairGenerator;
import org.bouncycastle.crypto.modes.GCMBlockCipher;
import org.bouncycastle.crypto.modes.GCMModeCipher;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.RSAKeyGenerationParameters;
import org.springframework.stereotype.Component;

/** Doğrudan API kaynaklı kullanımlar (JCA ve BouncyCastle lightweight API). Pozitif kontrol grubu. */
@Component
public class DirectApiExamples {

    /** CASE D1: JCA RSA-2048 anahtar üretimi + SHA256withRSA imza. */
    public byte[] d1RsaSignature(byte[] data) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();
        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initSign(kp.getPrivate());
        sig.update(data);
        return sig.sign();
    }

    /** CASE D2: JCA AES-256-GCM şifreleme (simetrik; Grover etkisi, Shor değil). */
    public byte[] d2AesGcm(byte[] plaintext) throws Exception {
        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(256);
        SecretKey key = kg.generateKey();
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
        return cipher.doFinal(plaintext);
    }

    /** CASE D3: JCA ECDH (secp256r1) anahtar anlaşması. */
    public byte[] d3Ecdh() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair a = kpg.generateKeyPair();
        KeyPair b = kpg.generateKeyPair();
        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        ka.init(a.getPrivate());
        ka.doPhase(b.getPublic(), true);
        return ka.generateSecret();
    }

    /** CASE D4: BouncyCastle lightweight API ile RSA-2048 anahtar üretimi. */
    public AsymmetricCipherKeyPair d4BcRsaKeyGen() {
        RSAKeyPairGenerator gen = new RSAKeyPairGenerator();
        gen.init(new RSAKeyGenerationParameters(BigInteger.valueOf(65537), new SecureRandom(), 2048, 112));
        return gen.generateKeyPair();
    }

    /** CASE D5: BouncyCastle lightweight API ile AES-GCM. */
    public byte[] d5BcAesGcm(byte[] key, byte[] nonce, String text) throws Exception {
        GCMModeCipher gcm = GCMBlockCipher.newInstance(AESEngine.newInstance());
        gcm.init(true, new AEADParameters(new KeyParameter(key), 128, nonce));
        byte[] in = text.getBytes(StandardCharsets.UTF_8);
        byte[] out = new byte[gcm.getOutputSize(in.length)];
        int len = gcm.processBytes(in, 0, in.length, out, 0);
        gcm.doFinal(out, len);
        return out;
    }

    /** CASE D6: JCA/JSSE SSLContext ile TLSv1.3 istemcisi. */
    public SSLContext d6TlsContext() throws Exception {
        SSLContext ctx = SSLContext.getInstance("TLSv1.3");
        ctx.init(null, null, new SecureRandom());
        return ctx;
    }
}

package com.example.pqcpilot;

import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWEHeader;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.RSAEncrypter;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.EncryptedJWT;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.jsonwebtoken.Jwts;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import javax.crypto.SecretKey;
import org.springframework.stereotype.Component;

/** Üst seviye kütüphane kaynaklı kullanımlar (jjwt, nimbus-jose-jwt). */
@Component
public class LibraryExamples {

    /** CASE L1: jjwt — RS256 anahtar çifti ve imza tamamen kütüphane API'siyle. */
    public String l1JjwtRs256() {
        KeyPair kp = Jwts.SIG.RS256.keyPair().build();
        return Jwts.builder().subject("user-1").signWith(kp.getPrivate(), Jwts.SIG.RS256).compact();
    }

    /** CASE L2: jjwt — HS256 (HMAC-SHA256) gizli anahtarla imza. */
    public String l2JjwtHs256() {
        SecretKey key = Jwts.SIG.HS256.key().build();
        return Jwts.builder().subject("user-2").signWith(key).compact();
    }

    /** CASE L3 (karma): anahtar JCA ile üretilir (L3a), imza jjwt ES256 ile atılır (L3b). */
    public String l3JjwtEs256WithJcaKey() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC"); // L3a
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair kp = kpg.generateKeyPair();
        return Jwts.builder().subject("user-3").signWith(kp.getPrivate(), Jwts.SIG.ES256).compact(); // L3b
    }

    /** CASE L4: nimbus-jose-jwt — RSA-2048 JWK üretimi ve RS256 imzalı JWT. */
    public String l4NimbusRs256() throws Exception {
        RSAKey rsaJwk = new RSAKeyGenerator(2048).keyID("rsa-1").generate();
        SignedJWT jwt = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(rsaJwk.getKeyID()).build(),
                new JWTClaimsSet.Builder().subject("user-4").build());
        jwt.sign(new RSASSASigner(rsaJwk));
        return jwt.serialize();
    }

    /** CASE L5: nimbus-jose-jwt — P-256 JWK üretimi ve ES256 imzalı JWT. */
    public String l5NimbusEs256() throws Exception {
        ECKey ecJwk = new ECKeyGenerator(Curve.P_256).keyID("ec-1").generate();
        SignedJWT jwt = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.ES256).keyID(ecJwk.getKeyID()).build(),
                new JWTClaimsSet.Builder().subject("user-5").build());
        jwt.sign(new ECDSASigner(ecJwk));
        return jwt.serialize();
    }

    /** CASE L6: nimbus-jose-jwt — JWE, RSA-OAEP-256 anahtar taşıma + A256GCM (gizlilik; HNDL açısından kritik). */
    public String l6NimbusJweRsaOaep(RSAPublicKey recipient) throws Exception {
        EncryptedJWT jwt = new EncryptedJWT(
                new JWEHeader(JWEAlgorithm.RSA_OAEP_256, EncryptionMethod.A256GCM),
                new JWTClaimsSet.Builder().subject("user-6").claim("iban", "TR00-ORNEK").build());
        jwt.encrypt(new RSAEncrypter(recipient));
        return jwt.serialize();
    }
}

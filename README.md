# pqc-pilot

CBOMkit doğrulama deneyi için küçük bir Spring Boot uygulaması (bitirme tezi, Aralık 2026).
Doğrudan API (JCA, BouncyCastle), üst seviye kütüphane (jjwt, nimbus-jose-jwt, Spring Security)
ve konfigürasyon (application.yml: TLS, OAuth2, Kafka SSL) kaynaklı kriptografi kullanımları içerir.

- Her kullanım kodda `CASE <id>` yorumuyla işaretlidir.
- `expected-pilot.yaml`: CBOMkit çalıştırılmadan önce yazılmış tahminler (ön kayıt).
- `.github/workflows/cbomkit.yml`: CBOMkit-action (Hyperion/sonar-cryptography) ve CBOMkit-theia'yı
  sabitlenmiş commit'lerle çalıştırır, sonuçları `cbomkit-sonuclari` artifact'i olarak yükler.

`src/main/resources/tls/` altındaki anahtar deposu yalnızca test amaçlı, kendinden imzalı bir sertifikadır (parola: changeit).
Bu uygulama çalıştırılmak için değil, taranmak için yazılmıştır.

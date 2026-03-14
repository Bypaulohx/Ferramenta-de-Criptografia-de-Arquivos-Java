package com.example.crypto;

import java.nio.file.*;
import java.security.*;
import java.security.spec.*;
import java.util.Base64;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

public class KeyUtil {
    public static void generateRSAKeyPair(Path outDir, int keySize) throws Exception {
        if (!Files.exists(outDir)) Files.createDirectories(outDir);
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(keySize);
        KeyPair kp = kpg.generateKeyPair();
        savePrivateKeyPem(outDir.resolve("private_key.pem"), kp.getPrivate());
        savePublicKeyPem(outDir.resolve("public_key.pem"), kp.getPublic());
    }

    public static void savePrivateKeyPem(Path path, PrivateKey privateKey) throws IOException {
        String pem = encodePem("PRIVATE KEY", privateKey.getEncoded());
        Files.write(path, pem.getBytes(StandardCharsets.US_ASCII));
    }

    public static void savePublicKeyPem(Path path, PublicKey publicKey) throws IOException {
        String pem = encodePem("PUBLIC KEY", publicKey.getEncoded());
        Files.write(path, pem.getBytes(StandardCharsets.US_ASCII));
    }

    private static String encodePem(String type, byte[] encoded) {
        String b64 = Base64.getEncoder().encodeToString(encoded);
        StringBuilder sb = new StringBuilder();
        sb.append("-----BEGIN ").append(type).append("-----\n");
        int index = 0;
        while (index < b64.length()) {
            int end = Math.min(index + 64, b64.length());
            sb.append(b64, index, end).append("\n");
            index = end;
        }
        sb.append("-----END ").append(type).append("-----\n");
        return sb.toString();
    }

    public static java.security.PublicKey loadPublicKey(Path pemPath) throws Exception {
        String pem = new String(Files.readAllBytes(pemPath), StandardCharsets.US_ASCII);
        String base64 = pem.replaceAll("-----BEGIN PUBLIC KEY-----", "")
                .replaceAll("-----END PUBLIC KEY-----", "")
                .replaceAll("\\s", "");
        byte[] keyBytes = Base64.getDecoder().decode(base64);
        X509EncodedKeySpec spec = new X509EncodedKeySpec(keyBytes);
        KeyFactory kf = KeyFactory.getInstance("RSA");
        return kf.generatePublic(spec);
    }

    public static java.security.PrivateKey loadPrivateKey(Path pemPath) throws Exception {
        String pem = new String(Files.readAllBytes(pemPath), StandardCharsets.US_ASCII);
        String base64 = pem.replaceAll("-----BEGIN PRIVATE KEY-----", "")
                .replaceAll("-----END PRIVATE KEY-----", "")
                .replaceAll("\\s", "");
        byte[] keyBytes = Base64.getDecoder().decode(base64);
        PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(keyBytes);
        KeyFactory kf = KeyFactory.getInstance("RSA");
        return kf.generatePrivate(spec);
    }
}

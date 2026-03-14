package com.example.crypto;

import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.file.*;
import java.security.*;
import java.util.Base64;
import com.google.gson.Gson;
import com.google.gson.JsonObject;

public class CryptoUtils {
    private static final int AES_KEY_SIZE = 256;
    private static final int GCM_IV_LENGTH = 12;
    private static final int GCM_TAG_LENGTH = 128; // bits

    public static void encryptFile(Path inFile, Path outFile, PublicKey rsaPublic) throws Exception {
        byte[] plain = Files.readAllBytes(inFile);

        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(AES_KEY_SIZE);
        SecretKey aesKey = kg.generateKey();

        byte[] iv = new byte[GCM_IV_LENGTH];
        SecureRandom.getInstanceStrong().nextBytes(iv);

        Cipher aesCipher = Cipher.getInstance("AES/GCM/NoPadding");
        GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
        aesCipher.init(Cipher.ENCRYPT_MODE, aesKey, gcmSpec);

        byte[] ciphertext = aesCipher.doFinal(plain);

        Cipher rsaCipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        rsaCipher.init(Cipher.WRAP_MODE, rsaPublic);
        byte[] wrappedKey = rsaCipher.wrap(aesKey);

        JsonObject root = new JsonObject();
        root.addProperty("wrappedKey", Base64.getEncoder().encodeToString(wrappedKey));
        root.addProperty("iv", Base64.getEncoder().encodeToString(iv));
        root.addProperty("ciphertext", Base64.getEncoder().encodeToString(ciphertext));

        Gson gson = new Gson();
        Files.write(outFile, gson.toJson(root).getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }

    public static void decryptFile(Path inFile, Path outFile, PrivateKey rsaPrivate) throws Exception {
        String json = new String(Files.readAllBytes(inFile), java.nio.charset.StandardCharsets.UTF_8);
        Gson gson = new Gson();
        JsonObject root = gson.fromJson(json, JsonObject.class);

        byte[] wrappedKey = Base64.getDecoder().decode(root.get("wrappedKey").getAsString());
        byte[] iv = Base64.getDecoder().decode(root.get("iv").getAsString());
        byte[] ciphertext = Base64.getDecoder().decode(root.get("ciphertext").getAsString());

        Cipher rsaCipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        rsaCipher.init(Cipher.UNWRAP_MODE, rsaPrivate);
        Key aesKey = rsaCipher.unwrap(wrappedKey, "AES", Cipher.SECRET_KEY);

        Cipher aesCipher = Cipher.getInstance("AES/GCM/NoPadding");
        GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
        aesCipher.init(Cipher.DECRYPT_MODE, (SecretKey) aesKey, gcmSpec);

        byte[] plain = aesCipher.doFinal(ciphertext);
        Files.write(outFile, plain);
    }
}

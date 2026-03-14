package com.example.crypto;

import java.nio.file.*;
import java.security.*;
import java.util.*;

public class Main {
    public static void main(String[] args) {
        if (args.length == 0) {
            printUsage();
            return;
        }
        try {
            switch (args[0]) {
                case "gen-keys":
                    int keySize = args.length > 1 ? Integer.parseInt(args[1]) : 3072;
                    Path outDir = Paths.get(args.length > 2 ? args[2] : "keys");
                    KeyUtil.generateRSAKeyPair(outDir, keySize);
                    System.out.println("Chaves geradas em " + outDir.toAbsolutePath());
                    break;
                case "encrypt":
                    Map<String, String> params = parseArgs(args);
                    Path in = Paths.get(params.get("in"));
                    Path out = Paths.get(params.getOrDefault("out", "encrypted.json"));
                    Path pub = Paths.get(params.get("pub"));
                    PublicKey publicKey = KeyUtil.loadPublicKey(pub);
                    CryptoUtils.encryptFile(in, out, publicKey);
                    System.out.println("Arquivo encriptado -> " + out.toAbsolutePath());
                    break;
                case "decrypt":
                    Map<String, String> p = parseArgs(args);
                    Path inFile = Paths.get(p.get("in"));
                    Path outFile = Paths.get(p.getOrDefault("out", "decrypted.bin"));
                    Path priv = Paths.get(p.get("priv"));
                    PrivateKey privateKey = KeyUtil.loadPrivateKey(priv);
                    CryptoUtils.decryptFile(inFile, outFile, privateKey);
                    System.out.println("Arquivo decriptado -> " + outFile.toAbsolutePath());
                    break;
                default:
                    printUsage();
            }
        } catch (Exception e) {
            System.err.println("Erro: " + e.getMessage());
            e.printStackTrace();
        }
    }

    private static Map<String, String> parseArgs(String[] args) {
        Map<String, String> map = new HashMap<>();
        for (int i = 1; i < args.length; i++) {
            if (args[i].startsWith("--")) {
                String key = args[i].substring(2);
                if (i + 1 < args.length) {
                    map.put(key, args[i + 1]);
                    i++;
                }
            } else if (args[i].contains("=")) {
                String[] kv = args[i].split("=", 2);
                map.put(kv[0], kv[1]);
            }
        }
        return map;
    }

    private static void printUsage() {
        System.out.println("Uso:");
        System.out.println("  gen-keys [keySize] [outDir]       Gera par de chaves RSA (default 3072)");
        System.out.println("  encrypt --in <input> --pub <pub.pem> [--out <out.json>]   Encripta arquivo");
        System.out.println("  decrypt --in <in.json> --priv <priv.pem> [--out <out.bin>] Decripta arquivo");
    }
}

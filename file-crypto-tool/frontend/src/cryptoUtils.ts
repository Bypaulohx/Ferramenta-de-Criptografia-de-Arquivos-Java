// cryptoUtils.ts - Implementação da lógica de criptografia usando Web Crypto API

export interface DadosCriptografados {
  chaveEnvolvida: string;
  iv: string;
  textoCifrado: string;
}

// Gera um par de chaves RSA
export async function gerarParChavesRSA(tamanhoChave: number = 3072): Promise<{ chavePublica: CryptoKey; chavePrivada: CryptoKey }> {
  const parChaves = await crypto.subtle.generateKey(
    {
      name: 'RSA-OAEP',
      modulusLength: tamanhoChave,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['encrypt', 'decrypt', 'wrapKey', 'unwrapKey']
  );
  return parChaves;
}

// Exporta chave pública para PEM
export async function exportPublicKeyToPem(publicKey: CryptoKey): Promise<string> {
  const exported = await crypto.subtle.exportKey('spki', publicKey);
  const exportedAsBase64 = btoa(String.fromCharCode(...Array.from(new Uint8Array(exported))));
  return `-----BEGIN PUBLIC KEY-----\n${exportedAsBase64.match(/.{1,64}/g)?.join('\n')}\n-----END PUBLIC KEY-----`;
}

// Exporta chave privada para PEM
export async function exportPrivateKeyToPem(privateKey: CryptoKey): Promise<string> {
  const exported = await crypto.subtle.exportKey('pkcs8', privateKey);
  const exportedAsBase64 = btoa(String.fromCharCode(...new Uint8Array(exported)));
  return `-----BEGIN PRIVATE KEY-----\n${exportedAsBase64.match(/.{1,64}/g)?.join('\n')}\n-----END PRIVATE KEY-----`;
}

// Importa chave pública de PEM
export async function importPublicKeyFromPem(pem: string): Promise<CryptoKey> {
  const pemContents = pem.replace(/-----BEGIN PUBLIC KEY-----/, '').replace(/-----END PUBLIC KEY-----/, '').replace(/\s/g, '');
  const binaryDer = Uint8Array.from(atob(pemContents), c => c.charCodeAt(0));
  return crypto.subtle.importKey(
    'spki',
    binaryDer,
    {
      name: 'RSA-OAEP',
      hash: 'SHA-256',
    } as RsaOaepParams,
    true,
    ['wrapKey']
  );
}

// Importa chave privada de PEM
export async function importPrivateKeyFromPem(pem: string): Promise<CryptoKey> {
  const pemContents = pem.replace(/-----BEGIN PRIVATE KEY-----/, '').replace(/-----END PRIVATE KEY-----/, '').replace(/\s/g, '');
  const binaryDer = Uint8Array.from(atob(pemContents), c => c.charCodeAt(0));
  return crypto.subtle.importKey(
    'pkcs8',
    binaryDer,
    {
      name: 'RSA-OAEP',
      hash: 'SHA-256',
    } as RsaOaepParams,
    true,
    ['unwrapKey']
  );
}

// Encripta um arquivo
export async function encryptFile(file: File, publicKey: CryptoKey): Promise<EncryptedData> {
  const fileData = await file.arrayBuffer();

  // Gera chave AES
  const aesKey = await crypto.subtle.generateKey(
    {
      name: 'AES-GCM',
      length: 256,
    },
    true,
    ['encrypt']
  );

  // Gera IV
  const iv = crypto.getRandomValues(new Uint8Array(12));

  // Encripta com AES-GCM
  const encrypted = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: iv,
    },
    aesKey,
    fileData
  );

  // Wrap da chave AES com RSA
  const wrappedKey = await crypto.subtle.wrapKey(
    'raw',
    aesKey,
    publicKey,
    {
      name: 'RSA-OAEP',
      hash: 'SHA-256',
    } as RsaOaepParams
  );

  return {
    wrappedKey: btoa(String.fromCharCode(...Array.from(new Uint8Array(wrappedKey)))),
    iv: btoa(String.fromCharCode(...Array.from(new Uint8Array(iv)))),
    ciphertext: btoa(String.fromCharCode(...Array.from(new Uint8Array(encrypted)))),
  };
}

// Decripta um arquivo
export async function decryptFile(encryptedData: EncryptedData, privateKey: CryptoKey): Promise<ArrayBuffer> {
  // Unwrap da chave AES
  const wrappedKey = Uint8Array.from(atob(encryptedData.wrappedKey), c => c.charCodeAt(0));
  const aesKey = await crypto.subtle.unwrapKey(
    'raw',
    wrappedKey,
    privateKey,
    {
      name: 'RSA-OAEP',
      hash: 'SHA-256',
    } as RsaOaepParams,
    {
      name: 'AES-GCM',
      length: 256,
    },
    true,
    ['decrypt']
  );

  // Decripta com AES-GCM
  const iv = Uint8Array.from(atob(encryptedData.iv), c => c.charCodeAt(0));
  const ciphertext = Uint8Array.from(atob(encryptedData.ciphertext), c => c.charCodeAt(0));

  const decrypted = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: iv,
    },
    aesKey,
    ciphertext
  );

  return decrypted;
}

// Converte EncryptedData para JSON string
export function encryptedDataToJson(data: EncryptedData): string {
  return JSON.stringify(data, null, 2);
}

// Converte JSON string para EncryptedData
export function jsonToEncryptedData(json: string): EncryptedData {
  return JSON.parse(json);
}

// Download de arquivo
export function downloadFile(data: ArrayBuffer | string, filename: string, mimeType: string = 'application/octet-stream') {
  const blob = new Blob([data], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

// Download de texto (PEM)
export function downloadText(text: string, filename: string) {
  const blob = new Blob([text], { type: 'text/plain' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}
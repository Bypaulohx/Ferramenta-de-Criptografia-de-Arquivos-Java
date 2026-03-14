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
export async function exportarChavePublicaParaPem(chavePublica: CryptoKey): Promise<string> {
  const exportada = await crypto.subtle.exportKey('spki', chavePublica);
  const exportadaComoBase64 = btoa(String.fromCharCode(...Array.from(new Uint8Array(exportada))));
  return `-----BEGIN PUBLIC KEY-----\n${exportadaComoBase64.match(/.{1,64}/g)?.join('\n')}\n-----END PUBLIC KEY-----`;
}

// Exporta chave privada para PEM
export async function exportarChavePrivadaParaPem(chavePrivada: CryptoKey): Promise<string> {
  const exportada = await crypto.subtle.exportKey('pkcs8', chavePrivada);
  const exportadaComoBase64 = btoa(String.fromCharCode(...Array.from(new Uint8Array(exportada))));
  return `-----BEGIN PRIVATE KEY-----\n${exportadaComoBase64.match(/.{1,64}/g)?.join('\n')}\n-----END PRIVATE KEY-----`;
}

// Importa chave pública de PEM
export async function importarChavePublicaDePem(pem: string): Promise<CryptoKey> {
  const conteudoPem = pem.replace(/-----BEGIN PUBLIC KEY-----/, '').replace(/-----END PUBLIC KEY-----/, '').replace(/\s/g, '');
  const binarioDer = Uint8Array.from(atob(conteudoPem), c => c.charCodeAt(0));
  return crypto.subtle.importKey(
    'spki',
    binarioDer,
    {
      name: 'RSA-OAEP',
      hash: 'SHA-256',
    } as RsaOaepParams,
    true,
    ['wrapKey']
  );
}

// Importa chave privada de PEM
export async function importarChavePrivadaDePem(pem: string): Promise<CryptoKey> {
  const conteudoPem = pem.replace(/-----BEGIN PRIVATE KEY-----/, '').replace(/-----END PRIVATE KEY-----/, '').replace(/\s/g, '');
  const binarioDer = Uint8Array.from(atob(conteudoPem), c => c.charCodeAt(0));
  return crypto.subtle.importKey(
    'pkcs8',
    binarioDer,
    {
      name: 'RSA-OAEP',
      hash: 'SHA-256',
    } as RsaOaepParams,
    true,
    ['unwrapKey']
  );
}

// Criptografa um arquivo
export async function criptografarArquivo(arquivo: File, chavePublica: CryptoKey): Promise<DadosCriptografados> {
  const dadosArquivo = await arquivo.arrayBuffer();

  // Gera chave AES
  const chaveAes = await crypto.subtle.generateKey(
    {
      name: 'AES-GCM',
      length: 256,
    },
    true,
    ['encrypt']
  );

  // Gera IV
  const iv = crypto.getRandomValues(new Uint8Array(12));

  // Criptografa com AES-GCM
  const criptografado = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: iv,
    },
    chaveAes,
    dadosArquivo
  );

  // Envolve a chave AES com RSA
  const chaveEnvolvida = await crypto.subtle.wrapKey(
    'raw',
    chaveAes,
    chavePublica,
    {
      name: 'RSA-OAEP',
      hash: 'SHA-256',
    } as RsaOaepParams
  );

  return {
    chaveEnvolvida: btoa(String.fromCharCode(...Array.from(new Uint8Array(chaveEnvolvida)))),
    iv: btoa(String.fromCharCode(...Array.from(new Uint8Array(iv)))),
    textoCifrado: btoa(String.fromCharCode(...Array.from(new Uint8Array(criptografado)))),
  };
}

// Descriptografa um arquivo
export async function descriptografarArquivo(dadosCriptografados: DadosCriptografados, chavePrivada: CryptoKey): Promise<ArrayBuffer> {
  // Desenvolve a chave AES
  const chaveEnvolvida = Uint8Array.from(atob(dadosCriptografados.chaveEnvolvida), c => c.charCodeAt(0));
  const chaveAes = await crypto.subtle.unwrapKey(
    'raw',
    chaveEnvolvida,
    chavePrivada,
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

  // Descriptografa com AES-GCM
  const iv = Uint8Array.from(atob(dadosCriptografados.iv), c => c.charCodeAt(0));
  const textoCifrado = Uint8Array.from(atob(dadosCriptografados.textoCifrado), c => c.charCodeAt(0));

  const descriptografado = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: iv,
    },
    chaveAes,
    textoCifrado
  );

  return descriptografado;
}

// Converte DadosCriptografados para string JSON
export function dadosCriptografadosParaJson(dados: DadosCriptografados): string {
  return JSON.stringify(dados, null, 2);
}

// Converte string JSON para DadosCriptografados
export function jsonParaDadosCriptografados(json: string): DadosCriptografados {
  return JSON.parse(json);
}

// Download de arquivo
export function baixarArquivo(dados: ArrayBuffer | string, nomeArquivo: string, tipoMime: string = 'application/octet-stream') {
  const blob = new Blob([dados], { type: tipoMime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = nomeArquivo;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

// Download de texto (PEM)
export function baixarTexto(texto: string, nomeArquivo: string) {
  const blob = new Blob([texto], { type: 'text/plain' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = nomeArquivo;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}
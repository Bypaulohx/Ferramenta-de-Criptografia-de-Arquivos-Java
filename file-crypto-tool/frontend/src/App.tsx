import React, { useState } from 'react';
import './App.css';
import {
  gerarParChavesRSA,
  exportarChavePublicaParaPem,
  exportarChavePrivadaParaPem,
  importarChavePublicaDePem,
  importarChavePrivadaDePem,
  criptografarArquivo,
  descriptografarArquivo,
  dadosCriptografadosParaJson,
  jsonParaDadosCriptografados,
  baixarArquivo,
  baixarTexto,
  DadosCriptografados,
} from './cryptoUtils';

function App() {
  const [activeTab, setActiveTab] = useState<'generate' | 'encrypt' | 'decrypt'>('generate');
  const [keySize, setKeySize] = useState(3072);
  const [generating, setGenerating] = useState(false);

  // Encrypt state
  const [encryptFileInput, setEncryptFileInput] = useState<File | null>(null);
  const [publicKeyPem, setPublicKeyPem] = useState('');
  const [encrypting, setEncrypting] = useState(false);

  // Decrypt state
  const [decryptFileInput, setDecryptFileInput] = useState<File | null>(null);
  const [privateKeyPem, setPrivateKeyPem] = useState('');
  const [decrypting, setDecrypting] = useState(false);

  const handleGenerateKeys = async () => {
    setGenerating(true);
    try {
      const parChaves = await gerarParChavesRSA(keySize);
      const pemPublica = await exportarChavePublicaParaPem(parChaves.chavePublica);
      const pemPrivada = await exportarChavePrivadaParaPem(parChaves.chavePrivada);

      baixarTexto(pemPublica, 'chave_publica.pem');
      baixarTexto(pemPrivada, 'chave_privada.pem');

      alert('Chaves geradas e baixadas com sucesso!');
    } catch (error) {
      alert('Erro ao gerar chaves: ' + error);
    }
    setGenerating(false);
  };

  const handleEncrypt = async () => {
    if (!encryptFileInput || !publicKeyPem) {
      alert('Selecione um arquivo e forneça a chave pública.');
      return;
    }

    setEncrypting(true);
    try {
      const chavePublica = await importarChavePublicaDePem(publicKeyPem);
      const criptografado = await criptografarArquivo(encryptFileInput, chavePublica);
      const json = dadosCriptografadosParaJson(criptografado);

      baixarArquivo(json, 'arquivo_criptografado.json', 'application/json');
      alert('Arquivo criptografado e baixado com sucesso!');
    } catch (error) {
      alert('Erro ao criptografar: ' + error);
    }
    setEncrypting(false);
  };

  const handleDecrypt = async () => {
    if (!decryptFileInput || !privateKeyPem) {
      alert('Selecione um arquivo criptografado e forneça a chave privada.');
      return;
    }

    setDecrypting(true);
    try {
      const conteudoArquivo = await decryptFileInput.text();
      const dadosCriptografados: DadosCriptografados = jsonParaDadosCriptografados(conteudoArquivo);
      const chavePrivada = await importarChavePrivadaDePem(privateKeyPem);
      const descriptografado = await descriptografarArquivo(dadosCriptografados, chavePrivada);

      const nomeOriginal = decryptFileInput.name.replace('.json', '').replace('encrypted', 'descriptografado');
      baixarArquivo(descriptografado, nomeOriginal);
      alert('Arquivo descriptografado e baixado com sucesso!');
    } catch (error) {
      alert('Erro ao descriptografar: ' + error);
    }
    setDecrypting(false);
  };

  return (
    <div className="App">
      <header className="App-header">
        <h1>Ferramenta de Criptografia de Arquivos</h1>
        <p>Baseada em AES-256-GCM + RSA-OAEP</p>
      </header>

      <div className="tabs">
        <button
          className={activeTab === 'generate' ? 'active' : ''}
          onClick={() => setActiveTab('generate')}
        >
          Gerar Chaves
        </button>
        <button
          className={activeTab === 'encrypt' ? 'active' : ''}
          onClick={() => setActiveTab('encrypt')}
        >
          Criptografar
        </button>
        <button
          className={activeTab === 'decrypt' ? 'active' : ''}
          onClick={() => setActiveTab('decrypt')}
        >
          Descriptografar
        </button>
      </div>

      <div className="tab-content">
        {activeTab === 'generate' && (
          <div>
            <h2>Gerar Par de Chaves RSA</h2>
            <label>
              Tamanho da chave (bits):
              <select value={keySize} onChange={(e) => setKeySize(Number(e.target.value))}>
                <option value={2048}>2048</option>
                <option value={3072}>3072</option>
                <option value={4096}>4096</option>
              </select>
            </label>
            <br />
            <button onClick={handleGenerateKeys} disabled={generating}>
              {generating ? 'Gerando...' : 'Gerar e Baixar Chaves'}
            </button>
          </div>
        )}

        {activeTab === 'encrypt' && (
          <div>
            <h2>Criptografar Arquivo</h2>
            <label>
              Arquivo a criptografar:
              <input
                type="file"
                onChange={(e) => setEncryptFileInput(e.target.files?.[0] || null)}
              />
            </label>
            <br />
            <label>
              Chave Pública (PEM):
              <textarea
                value={publicKeyPem}
                onChange={(e) => setPublicKeyPem(e.target.value)}
                placeholder="Cole a chave pública aqui..."
                rows={10}
                cols={50}
              />
            </label>
            <br />
            <button onClick={handleEncrypt} disabled={encrypting}>
              {encrypting ? 'Criptografando...' : 'Criptografar e Baixar'}
            </button>
          </div>
        )}

        {activeTab === 'decrypt' && (
          <div>
            <h2>Descriptografar Arquivo</h2>
            <label>
              Arquivo criptografado (.json):
              <input
                type="file"
                accept=".json"
                onChange={(e) => setDecryptFileInput(e.target.files?.[0] || null)}
              />
            </label>
            <br />
            <label>
              Chave Privada (PEM):
              <textarea
                value={privateKeyPem}
                onChange={(e) => setPrivateKeyPem(e.target.value)}
                placeholder="Cole a chave privada aqui..."
                rows={10}
                cols={50}
              />
            </label>
            <br />
            <button onClick={handleDecrypt} disabled={decrypting}>
              {decrypting ? 'Descriptografando...' : 'Descriptografar e Baixar'}
            </button>
          </div>
        )}
      </div>
    </div>
  );
}

export default App;

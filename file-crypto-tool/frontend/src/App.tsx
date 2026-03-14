import React, { useState } from 'react';
import './App.css';
import {
  generateRSAKeyPair,
  exportPublicKeyToPem,
  exportPrivateKeyToPem,
  importPublicKeyFromPem,
  importPrivateKeyFromPem,
  encryptFile,
  decryptFile,
  encryptedDataToJson,
  jsonToEncryptedData,
  downloadFile,
  downloadText,
  EncryptedData,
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
      const keyPair = await generateRSAKeyPair(keySize);
      const publicPem = await exportPublicKeyToPem(keyPair.publicKey);
      const privatePem = await exportPrivateKeyToPem(keyPair.privateKey);

      downloadText(publicPem, 'public_key.pem');
      downloadText(privatePem, 'private_key.pem');

      alert('Chaves geradas e baixadas!');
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
      const publicKey = await importPublicKeyFromPem(publicKeyPem);
      const encrypted = await encryptFile(encryptFileInput, publicKey);
      const json = encryptedDataToJson(encrypted);

      downloadFile(json, 'encrypted.json', 'application/json');
      alert('Arquivo encriptado e baixado!');
    } catch (error) {
      alert('Erro ao encriptar: ' + error);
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
      const fileContent = await decryptFileInput.text();
      const encryptedData: EncryptedData = jsonToEncryptedData(fileContent);
      const privateKey = await importPrivateKeyFromPem(privateKeyPem);
      const decrypted = await decryptFile(encryptedData, privateKey);

      const originalName = decryptFileInput.name.replace('.json', '').replace('encrypted', 'decrypted');
      downloadFile(decrypted, originalName);
      alert('Arquivo decriptado e baixado!');
    } catch (error) {
      alert('Erro ao decriptar: ' + error);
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
          Encriptar
        </button>
        <button
          className={activeTab === 'decrypt' ? 'active' : ''}
          onClick={() => setActiveTab('decrypt')}
        >
          Decriptar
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
            <h2>Encriptar Arquivo</h2>
            <label>
              Arquivo a encriptar:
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
              {encrypting ? 'Encriptando...' : 'Encriptar e Baixar'}
            </button>
          </div>
        )}

        {activeTab === 'decrypt' && (
          <div>
            <h2>Decriptar Arquivo</h2>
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
              {decrypting ? 'Decriptando...' : 'Decriptar e Baixar'}
            </button>
          </div>
        )}
      </div>
    </div>
  );
}

export default App;

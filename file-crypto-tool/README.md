# Ferramenta de Criptografia de Arquivos

Ferramenta para encriptação de arquivos usando AES-GCM (simétrico) e RSA-OAEP para proteção (wrap) da chave AES.

Disponível em duas versões:
- **CLI Java**: Para uso em linha de comando
- **Web App TypeScript**: Interface web moderna (React + Web Crypto API)

## Funcionalidades
- Geração de par RSA (private/public)
- Encriptação de arquivos usando AES-256/GCM + wrap com RSA/OAEP(SHA-256)
- Decriptação usando a chave privada RSA
- Interface web intuitiva para operações de criptografia

## Versão CLI (Java)

### Pré-requisitos
- Java 21+
- Maven 3.6+

### Uso rápido
```bash
mvn package
java -jar target/file-crypto-tool-1.0.0.jar gen-keys 3072 keys
java -jar target/file-crypto-tool-1.0.0.jar encrypt --in mensagem.txt --pub keys/public_key.pem --out mensagem.encrypted.json
java -jar target/file-crypto-tool-1.0.0.jar decrypt --in mensagem.encrypted.json --priv keys/private_key.pem --out mensagem.decrypted.txt
```

## Versão Web (TypeScript/React)

### Pré-requisitos
- Node.js 16+
- Navegador moderno com suporte a Web Crypto API

### Como executar
```bash
cd frontend
npm install
npm start
```
Acesse `http://localhost:3000` no navegador.

### Como usar a Web App
1. **Gerar Chaves**: Clique em "Gerar Chaves" para baixar as chaves RSA em formato PEM.
2. **Encriptar**: Selecione um arquivo, cole a chave pública e clique em "Encriptar".
3. **Decriptar**: Selecione o arquivo .json criptografado, cole a chave privada e clique em "Decriptar".

## Observações de segurança
- Nunca reutilize IVs com a mesma chave AES em GCM. O código usa IVs aleatórios de 12 bytes por arquivo.
- Proteja as chaves privadas RSA (não as coloque em repositórios públicos).
- Para arquivos grandes, implemente streaming (lotes/chunks) — a versão atual carrega o arquivo inteiro em memória.
- A versão web executa tudo no navegador, mantendo a segurança do lado cliente.

## Screenshots (exemplos)
1. Terminal: `gen-keys`
2. Terminal: `encrypt`
3. Terminal: `decrypt`
4. Web App: Interface principal

(Insira as imagens em `docs/screenshots/` e adicione as tags Markdown correspondentes aqui.)

## Deploy
- **Web App**: Pronto para Vercel. Execute `npm run build` e faça deploy do diretório `build/`.

## Contribuição
Pull requests bem-vindos. Veja `CONTRIBUTING.md`.

## Licença
MIT

1. Descrição do Projeto

O ServidorSeguro é um sistema cliente-servidor desenvolvido em Python, que implementa um protocolo de comunicação segura. O objetivo é garantir:

Confidencialidade: mensagens cifradas com AES usando uma chave simétrica temporária.

Integridade: cada mensagem contém um hash SHA-256 para detetar alterações.

Controle de comunicação: a sequência de estados garante que mensagens fora de ordem ou inválidas são rejeitadas.

A solução implementa explicitamente os mecanismos criptográficos, sem recorrer a TLS/SSL ou bibliotecas de comunicação segura de alto nível.

2. Arquitetura do Sistema

O sistema segue o modelo cliente-servidor:

Servidor

Possui uma identidade criptográfica permanente (par de chaves RSA).

Aceita ligações TCP de clientes.

Gerencia sessões seguras e valida a integridade das mensagens recebidas.

Processa comandos do cliente, respondendo com mensagens cifradas.

Cliente

Liga-se ao servidor via socket TCP.

Não possui segredos permanentes; gera uma chave simétrica temporária para cada sessão.

Envia comandos e recebe respostas cifradas, seguindo a sequência de estados do protocolo.

Estados da Ligação

CONECTADO: ligação TCP estabelecida.

TROCA_CHAVES: handshake seguro com RSA para partilha da chave simétrica.

SESSAO_SEGURA: comunicação cifrada com AES.

FECHADO: sessão terminada.

3. Funcionalidades

O cliente pode executar os seguintes comandos:

Comando	Descrição
MSG <texto>	Envia uma mensagem ao servidor.
TIME	Solicita a hora atual do servidor.
SAVE <texto>	Guarda a mensagem num ficheiro de log do servidor.
EXIT	Termina a ligação com o servidor.
4. Preparação Criptográfica

RSA (assimétrica): usada para trocar a chave simétrica de forma segura.

AES (simétrica): usada para cifrar toda a comunicação da sessão.

Hash SHA-256: garante integridade das mensagens.

O módulo Crypto_Utils.py implementa funções para:

Gerar e carregar chaves RSA.

Gerar chave simétrica.

Cifrar e decifrar mensagens com RSA e AES.

Criar e processar pacotes seguros com hash de integridade.

5. Instalação

Clonar o repositório:

git clone https://github.com/usuario/ServidorSeguro.git
cd ServidorSeguro


Criar e ativar um ambiente virtual (opcional, recomendado):

python -m venv venv
# Windows
venv\Scripts\activate
# Linux/Mac
source venv/bin/activate


Instalar dependências:

pip install cryptography

6. Estrutura do Projeto
ServidorSeguro/
├── client.py
├── server.py
├── Crypto_Utils.py
├── Protocol.py
├── keys/
│   ├── server_public.pem
│   └── server_private.pem
└── README.md

7. Execução

Executar o servidor:

python server.py


Em outra consola, executar o cliente:

python client.py


Seguir as instruções no cliente para enviar comandos e interagir com o servidor.

8. Limitações

Suporta apenas um cliente por vez.

A chave simétrica é temporária e válida apenas para a sessão corrente.

Não implementa mecanismos de recuperação automática em caso de falha de rede.

9. Possíveis Melhorias Futuras

Suporte a múltiplos clientes simultâneos (threading ou asyncio).

Implementação de autenticação de clientes.

Protocolos de renovação de chave simétrica durante sessões longas.

Log de auditoria seguro e criptografado.

10. Segurança

Nenhuma mensagem é enviada em texto claro, incluindo mensagens de erro.

Alterações maliciosas ou pacotes fora de ordem são rejeitados.

O canal seguro é estabelecido com RSA + AES + Hash SHA-256.
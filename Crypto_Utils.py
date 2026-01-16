import os
import secrets
import base64
import hashlib
import json
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.fernet import Fernet
import Protocol  # Importa as configurações e caminhos


# --- GESTÃO DE CHAVES RSA (ASSIMÉTRICA) ---

def GerarChavesServidorSeNaoExistirem():
    """Gera o par de chaves RSA (pública e privada) se não existirem."""
    if not os.path.exists(Protocol.KEYS_DIR):
        try:
            os.makedirs(Protocol.KEYS_DIR)
            print(f"Pasta '{Protocol.KEYS_DIR}' criada.")
        except OSError as e:
            print(f"Erro ao criar diretoria de chaves: {e}")
            return

    if os.path.exists(Protocol.SERVER_PRIVATE_KEY_PATH):
        return

    print("Gerar novas chaves RSA (2048 bits)...")

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    with open(Protocol.SERVER_PRIVATE_KEY_PATH, "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption()
        ))

    public_key = private_key.public_key()
    with open(Protocol.SERVER_PUBLIC_KEY_PATH, "wb") as f:
        f.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))

    print("Chaves geradas com sucesso.")


def CarregarBytesChavePublica():
    """Lê o ficheiro .pem da chave pública e retorna bytes crus para envio."""
    try:
        with open(Protocol.SERVER_PUBLIC_KEY_PATH, "rb") as f:
            return f.read()
    except FileNotFoundError:
        print("Erro: Chave pública não encontrada.")
        return None


def CarregarChavePrivada():
    """Carrega o objeto da chave privada (apenas para uso interno do servidor)."""
    try:
        with open(Protocol.SERVER_PRIVATE_KEY_PATH, "rb") as f:
            return serialization.load_pem_private_key(f.read(), password=None)
    except FileNotFoundError:
        print("Erro: Chave privada não encontrada.")
        return None


def CifrarRSA(chavePublicaBytes, dadosParaCifrar):
    """Cifra dados usando a chave pública (RSA)."""
    public_key = serialization.load_pem_public_key(chavePublicaBytes)
    return public_key.encrypt(
        dadosParaCifrar,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )


def DecifrarRSA(dadosCifrados):
    """Decifra dados usando a chave privada do servidor (RSA)."""
    private_key = CarregarChavePrivada()
    if not private_key:
        return None

    try:
        return private_key.decrypt(
            dadosCifrados,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
    except Exception as e:
        print(f"Erro RSA ao decifrar: {e}")
        return None


# --- GESTÃO DE CHAVE SIMÉTRICA (AES) ---

def GerarChaveSimetrica():
    """Gera uma chave aleatória de 32 bytes para AES."""
    return secrets.token_bytes(32)


def PrepararFernet(chaveBytes):
    """Converte chave de 32 bytes para o formato base64 exigido pelo Fernet."""
    return Fernet(base64.urlsafe_b64encode(chaveBytes))


def CifrarAES(textoClaro, chaveSimetrica):
    """Cifra texto usando AES (Fernet). Retorna bytes."""
    f = PrepararFernet(chaveSimetrica)
    if isinstance(textoClaro, str):
        textoClaro = textoClaro.encode('utf-8')
    return f.encrypt(textoClaro)


def DecifrarAES(bytesCifrados, chaveSimetrica):
    """Decifra bytes usando AES. Retorna string ou None se falhar."""
    try:
        f = PrepararFernet(chaveSimetrica)
        return f.decrypt(bytesCifrados).decode('utf-8')
    except Exception:
        return None


# --- HASH E ProtocolO ---

def CalcularHash(dadosBytes):
    """Calcula hash SHA-256 de dados em bytes."""
    return hashlib.sha256(dadosBytes).hexdigest()


def CriarPacote(tipo, mensagemTexto, chaveSimetrica):
    """Cria pacote seguro: TIPO | DADOS CIFRADOS | HASH."""
    dadosCifrados = CifrarAES(mensagemTexto, chaveSimetrica)
    hashMsg = CalcularHash(mensagemTexto.encode('utf-8'))
    pacote = {
        "tipo": tipo,
        "dados": base64.b64encode(dadosCifrados).decode('utf-8'),
        "hash": hashMsg
    }
    return json.dumps(pacote).encode('utf-8')


def ProcessarPacote(pacoteBytes, chaveSimetrica):
    """Decifra pacote e valida hash. Retorna (tipo, textoOriginal) ou (None, None)."""
    try:
        pacote = json.loads(pacoteBytes.decode('utf-8'))
        tipo = pacote['tipo']
        dadosCifradosB64 = pacote['dados']
        hashRecebido = pacote['hash']

        dadosCifrados = base64.b64decode(dadosCifradosB64)
        textoOriginal = DecifrarAES(dadosCifrados, chaveSimetrica)
        if textoOriginal is None:
            raise ValueError("Falha na decifragem AES")

        hashCalculado = CalcularHash(textoOriginal.encode('utf-8'))
        if hashRecebido != hashCalculado:
            print(f"Alerta de segurança: Hash inválido! Recebido: {hashRecebido} vs Calculado: {hashCalculado}")
            return None, None

        return tipo, textoOriginal

    except json.JSONDecodeError:
        print("Erro: Pacote não é um JSON válido.")
        return None, None
    except Exception as e:
        print(f"Erro no processamento do pacote: {e}")
        return None, None

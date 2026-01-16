# secure_protocol/protocol.py
import os

# --- Configurações de Rede ---
HOST = '127.0.0.1'
PORT = 5000
BUFFER_SIZE = 4096

# --- Caminhos dos Ficheiros ---
# Garante que funciona em Windows/Linux/Mac usando os.path.join
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
KEYS_DIR = os.path.join(BASE_DIR, 'keys')

SERVER_PRIVATE_KEY_PATH = os.path.join(KEYS_DIR, 'server_private.pem')
SERVER_PUBLIC_KEY_PATH = os.path.join(KEYS_DIR, 'server_public.pem')
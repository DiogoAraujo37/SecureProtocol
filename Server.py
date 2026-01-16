import socket
import enum
from datetime import datetime

import Crypto_Utils as crypto  # Funções de segurança
import Protocol


# Estados do Servidor
class EstadoServidor(enum.Enum):
    CONECTADO = 1
    TROCA_CHAVES = 2
    SESSAO_SEGURA = 3
    FECHADO = 4


class ServidorSeguro:
    def __init__(self):
        # Garantir identidade RSA
        crypto.GerarChavesServidorSeNaoExistirem()

        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind((Protocol.HOST, Protocol.PORT))
        self.sock.listen(1)
        print(f"Servidor a ouvir em {Protocol.HOST}:{Protocol.PORT}")
        print("Identidade RSA carregada.")

    def Iniciar(self):
        """Loop principal para aceitar conexões."""
        try:
            while True:
                print("Aguardando cliente...")
                conn, addr = self.sock.accept()
                self.GerirCliente(conn, addr)
        except KeyboardInterrupt:
            print("Servidor encerrado manualmente.")
        finally:
            self.sock.close()

    def GerirCliente(self, conn, addr):
        """Gerencia a conexão com um cliente."""
        estado = EstadoServidor.CONECTADO
        print(f"[{estado.name}] Cliente conectado: {addr}")

        chaveSessao = None

        try:
            # --- Handshake ---
            estado = EstadoServidor.TROCA_CHAVES
            print(f"[{estado.name}] Iniciando troca de chaves...")

            # Enviar chave pública do servidor
            pub_key_bytes = crypto.CarregarBytesChavePublica()
            conn.sendall(pub_key_bytes)

            # Receber chave simétrica cifrada
            chaveCifrada = conn.recv(Protocol.BUFFER_SIZE)
            if not chaveCifrada:
                raise ValueError("Cliente desconectou durante handshake")

            # Decifrar chave simétrica
            chaveSessao = crypto.DecifrarRSA(chaveCifrada)
            if not chaveSessao:
                raise ValueError("Falha ao decifrar chave de sessão")

            estado = EstadoServidor.SESSAO_SEGURA
            print(f"[{estado.name}] Sessão segura estabelecida.")

            # Confirmar handshake
            pacoteConfirm = crypto.CriarPacote("INFO", "Handshake OK. Canal seguro.", chaveSessao)
            conn.sendall(pacoteConfirm)

            # Loop de processamento de comandos
            self.ProcessarComandos(conn, chaveSessao, addr)

        except Exception as e:
            print(f"Erro com cliente {addr}: {e}")
            if chaveSessao and estado == EstadoServidor.SESSAO_SEGURA:
                pktErro = crypto.CriarPacote("ERRO", f"Erro no servidor: {str(e)}", chaveSessao)
                try:
                    conn.sendall(pktErro)
                except:
                    pass
        finally:
            estado = EstadoServidor.FECHADO
            conn.close()
            print(f"[{estado.name}] Conexão encerrada com {addr}")

    def ProcessarComandos(self, conn, chaveSessao, addr):
        """Loop de processamento de comandos cifrados, com validação de estados."""
        estado = EstadoServidor.SESSAO_SEGURA  # Garantimos que só processamos nesta fase

        while True:
            try:
                data = conn.recv(Protocol.BUFFER_SIZE)
                if not data:
                    print(f"Cliente {addr} desconectou inesperadamente.")
                    break  # Cliente fechou o socket

                # --- Verificar estado antes de processar ---
                if estado != EstadoServidor.SESSAO_SEGURA:
                    print(f"Mensagem fora de ordem de {addr}. Estado atual: {estado.name}")
                    pktErr = crypto.CriarPacote("ERRO", "Mensagem recebida fora de ordem.", chaveSessao)
                    conn.sendall(pktErr)
                    continue  # Ignora pacote

                # --- Processar pacote seguro ---
                tipo, msgTexto = crypto.ProcessarPacote(data, chaveSessao)

                if msgTexto is None:
                    print(f"Pacote de {addr} rejeitado (integridade falhou ou decifragem).")
                    pktErr = crypto.CriarPacote("ERRO", "Integridade da mensagem inválida.", chaveSessao)
                    conn.sendall(pktErr)
                    continue

                print(f"Recebido [{tipo}] de {addr}: {msgTexto}")

                # --- Lógica de comandos ---
                respostaTexto = ""
                tipoResp = "RESPOSTA"

                if tipo == "EXIT":
                    print(f"Cliente {addr} solicitou saída.")
                    break

                elif tipo == "TIME":
                    horaAtual = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    respostaTexto = f"Hora do servidor: {horaAtual}"

                elif tipo == "SAVE":
                    with open("server_log.txt", "a") as f:
                        timestamp = datetime.now().strftime("%H:%M:%S")
                        f.write(f"[{timestamp}] {addr}: {msgTexto}\n")
                    respostaTexto = "Mensagem guardada no servidor com sucesso."

                elif tipo == "MSG":
                    respostaTexto = f"Servidor recebeu: {msgTexto}"

                else:
                    respostaTexto = "Comando desconhecido."
                    tipoResp = "ERRO"

                # --- Enviar resposta cifrada ---
                pktResp = crypto.CriarPacote(tipoResp, respostaTexto, chaveSessao)
                conn.sendall(pktResp)

            except Exception as e:
                print(f"Erro na comunicação com {addr}: {e}")
                if estado == EstadoServidor.SESSAO_SEGURA:
                    pktErr = crypto.CriarPacote("ERRO", f"Erro interno no servidor: {str(e)}", chaveSessao)
                    try:
                        conn.sendall(pktErr)
                    except:
                        pass
                break


if __name__ == "__main__":
    servidor = ServidorSeguro()
    servidor.Iniciar()

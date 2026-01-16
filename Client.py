import socket
import Protocol
import Crypto_Utils as crypto


class ClienteSeguro:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.chaveSessao = None

    def Conectar(self):
        """Inicia a conexão TCP e realiza handshake."""
        try:
            print(f"Conectando a {Protocol.HOST}:{Protocol.PORT}...")
            self.sock.connect((Protocol.HOST, Protocol.PORT))

            if self.RealizarHandshake():
                print("Sessão segura estabelecida!")
                print("Comandos disponíveis: MSG <texto>, TIME, SAVE <texto>, EXIT")
                self.LoopPrincipal()
            else:
                print("Falha no handshake. Encerrando.")

        except ConnectionRefusedError:
            print("Erro: Não foi possível conectar ao servidor.")
        except Exception as e:
            print(f"Erro crítico: {e}")
        finally:
            self.sock.close()

    def RealizarHandshake(self):
        """Executa handshake seguro: recebe chave pública, envia chave AES cifrada."""
        try:
            print("A receber chave pública do servidor...")
            serverPubBytes = self.sock.recv(Protocol.BUFFER_SIZE)

            self.chaveSessao = crypto.GerarChaveSimetrica()

            chaveCifrada = crypto.CifrarRSA(serverPubBytes, self.chaveSessao)

            print("A enviar chave de sessão cifrada...")
            self.sock.sendall(chaveCifrada)

            confirmData = self.sock.recv(Protocol.BUFFER_SIZE)
            tipo, msg = crypto.ProcessarPacote(confirmData, self.chaveSessao)

            if msg and "OK" in msg:
                print(f"Servidor confirmou: {msg}")
                return True
            return False

        except Exception as e:
            print(f"Erro no handshake: {e}")
            return False

    def LoopPrincipal(self):
        """Loop de leitura de comandos do utilizador."""
        while True:
            try:
                userInput = input("Tu > ").strip()
                if not userInput:
                    continue

                parts = userInput.split(' ', 1)
                cmd = parts[0].upper()
                tipo = ""
                conteudo = userInput

                if cmd == "EXIT":
                    tipo = "EXIT"
                    conteudo = "Logout"
                elif cmd == "TIME":
                    tipo = "TIME"
                    conteudo = ""
                elif cmd == "SAVE":
                    if len(parts) < 2:
                        print("Uso correto: SAVE <texto a guardar>")
                        continue
                    tipo = "SAVE"
                    conteudo = parts[1]
                elif cmd == "MSG":
                    if len(parts) < 2:
                        print("Uso correto: MSG <texto>")
                        continue
                    tipo = "MSG"
                    conteudo = parts[1]
                else:
                    print("Comando inválido. Use: MSG <texto>, TIME, SAVE <texto> ou EXIT")
                    continue

                pacoteBytes = crypto.CriarPacote(tipo, conteudo, self.chaveSessao)
                self.sock.sendall(pacoteBytes)

                if tipo == "EXIT":
                    print("Encerrando conexão...")
                    break

                data = self.sock.recv(Protocol.BUFFER_SIZE)
                if not data:
                    print("Servidor desconectou.")
                    break

                tipoResp, textoResp = crypto.ProcessarPacote(data, self.chaveSessao)
                if textoResp:
                    print(f"[{tipoResp}] Servidor: {textoResp}")
                else:
                    print("Erro: Resposta inválida ou integridade falhou.")

            except KeyboardInterrupt:
                print("Interrupção detetada. A sair...")
                break
            except Exception as e:
                print(f"Erro na comunicação: {e}")
                break


if __name__ == "__main__":
    cliente = ClienteSeguro()
    cliente.Conectar()

from audit.resultado import criar_resultado

def extrair_config_sshd(saida):
    """Transforma a saída do 'sshd -T' em um dicionário: opção → lista de valores."""
    config = {}

    for linha in saida.splitlines():
        linha = linha.strip()
        if not linha:
            continue

        # Separa só no PRIMEIRO espaço: "allowusers admin suporte" → ["allowusers", "admin suporte"]
        partes = linha.split(maxsplit=1)
        nome = partes[0].lower()
        valor = partes[1] if len(partes) > 1 else ""

        config.setdefault(nome, []).append(valor)

    return config


LIMITE_TENTATIVAS = 4
LIMITE_TEMPO_LOGIN = 60


def valor(config, opcao):
    """Primeiro valor de uma opção, em minúsculas, ou None se ela não existir."""
    valores = config.get(opcao)
    if not valores:
        return None
    return valores[0].lower()


def nao_avaliado(controle, opcao):
    return criar_resultado(
        controle, "NAO_AVALIADO",
        motivo=f"Opção '{opcao}' não encontrada na configuração.",
        evidencia="Ausente na saída do sshd -T.",
    )


def avaliar_root(config):
    """SEC-101: login direto como root."""
    root = valor(config, "permitrootlogin")
    if root is None:
        return nao_avaliado("SEC-101", "permitrootlogin")

    evidencia = f"permitrootlogin {root}"
    if root == "no":
        return criar_resultado("SEC-101", "PASSOU",
                               motivo="Login direto como root desabilitado.", evidencia=evidencia)
    if root == "yes":
        return criar_resultado("SEC-101", "FALHOU",
                               motivo="Root pode entrar direto, inclusive com senha.", evidencia=evidencia)
    return criar_resultado("SEC-101", "ATENCAO",
                           motivo="Root pode entrar direto com chave ou comando restrito.", evidencia=evidencia)


def avaliar_senha(config):
    """SEC-102: autenticação por senha."""
    senha = valor(config, "passwordauthentication")
    interativa = valor(config, "kbdinteractiveauthentication")
    if senha is None or interativa is None:
        return nao_avaliado("SEC-102", "passwordauthentication/kbdinteractiveauthentication")

    evidencia = f"passwordauthentication {senha}; kbdinteractiveauthentication {interativa}"
    if senha == "no" and interativa == "no":
        return criar_resultado("SEC-102", "PASSOU",
                               motivo="Acesso somente por chave.", evidencia=evidencia)
    return criar_resultado("SEC-102", "ATENCAO",
                           motivo="Login por senha habilitado: exposto a força bruta.", evidencia=evidencia)


def avaliar_senha_vazia(config):
    """SEC-103: senhas vazias."""
    vazia = valor(config, "permitemptypasswords")
    if vazia is None:
        return nao_avaliado("SEC-103", "permitemptypasswords")

    evidencia = f"permitemptypasswords {vazia}"
    if vazia == "no":
        return criar_resultado("SEC-103", "PASSOU",
                               motivo="Senhas vazias não são aceitas.", evidencia=evidencia)
    return criar_resultado("SEC-103", "FALHOU",
                           motivo="Contas com senha vazia podem entrar.", evidencia=evidencia)


def avaliar_tentativas(config):
    """SEC-104: máximo de tentativas de autenticação por conexão."""
    tentativas = valor(config, "maxauthtries")
    if tentativas is None or not tentativas.isdigit():
        return nao_avaliado("SEC-104", "maxauthtries")

    evidencia = f"maxauthtries {tentativas}"
    if int(tentativas) <= LIMITE_TENTATIVAS:
        return criar_resultado("SEC-104", "PASSOU",
                               motivo=f"No máximo {LIMITE_TENTATIVAS} tentativas por conexão.", evidencia=evidencia)
    return criar_resultado("SEC-104", "ATENCAO",
                           motivo=f"Mais de {LIMITE_TENTATIVAS} tentativas por conexão.", evidencia=evidencia)


def avaliar_tempo_login(config):
    """SEC-105: tempo para concluir a autenticação."""
    tempo = valor(config, "logingracetime")
    if tempo is None or not tempo.isdigit():
        return nao_avaliado("SEC-105", "logingracetime")

    evidencia = f"logingracetime {tempo}"
    if 1 <= int(tempo) <= LIMITE_TEMPO_LOGIN:
        return criar_resultado("SEC-105", "PASSOU",
                               motivo=f"Autenticação limitada a {LIMITE_TEMPO_LOGIN} segundos.", evidencia=evidencia)
    return criar_resultado("SEC-105", "ATENCAO",
                           motivo="Tempo de autenticação longo ou ilimitado (0).", evidencia=evidencia)


def avaliar_tuneis(config):
    """SEC-106: encaminhamento X11 e TCP."""
    x11 = valor(config, "x11forwarding")
    tcp = valor(config, "allowtcpforwarding")
    if x11 is None or tcp is None:
        return nao_avaliado("SEC-106", "x11forwarding/allowtcpforwarding")

    evidencia = f"x11forwarding {x11}; allowtcpforwarding {tcp}"
    if x11 == "no" and tcp == "no":
        return criar_resultado("SEC-106", "PASSOU",
                               motivo="Túneis X11 e TCP desabilitados.", evidencia=evidencia)
    return criar_resultado("SEC-106", "ATENCAO",
                           motivo="SSH permite criar túneis, que podem contornar o firewall.", evidencia=evidencia)


def avaliar_restricao_acesso(config):
    """SEC-107: lista de usuários ou grupos autorizados."""
    usuarios = config.get("allowusers")
    grupos = config.get("allowgroups")

    if usuarios or grupos:
        # Não copiamos os nomes para o relatório: só dizemos QUE existe a restrição.
        return criar_resultado("SEC-107", "PASSOU",
                               motivo="Acesso restrito a usuários ou grupos definidos.",
                               evidencia="allowusers/allowgroups definido.")
    return criar_resultado("SEC-107", "ATENCAO",
                           motivo="Qualquer conta válida do sistema pode tentar entrar.",
                           evidencia="Nem allowusers nem allowgroups definidos.")


def auditar_ssh(config):
    """Executa todos os controles do SSH e devolve sempre 7 resultados, em ordem."""
    return [
        avaliar_root(config),
        avaliar_senha(config),
        avaliar_senha_vazia(config),
        avaliar_tentativas(config),
        avaliar_tempo_login(config),
        avaliar_tuneis(config),
        avaliar_restricao_acesso(config),
    ]

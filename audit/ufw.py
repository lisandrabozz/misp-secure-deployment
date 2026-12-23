import json
import re
import sys

from audit.resultado import criar_resultado

ACOES_CONHECIDAS = {"ALLOW", "DENY", "REJECT", "LIMIT"}
PERFIS_CONHECIDOS = {"OpenSSH": "22"}
CONTROLES_DE_REGRAS = ("SEC-002", "SEC-003", "SEC-004")


# ---------------------------------------------------------------
# 1. EXTRAÇÃO: transforma o texto do UFW em dados organizados
# ---------------------------------------------------------------

def extrair_regras(saida):
    """Transforma a tabela de regras do 'ufw status verbose' em dados organizados."""
    regras = []
    nao_interpretadas = []
    dentro_da_tabela = False

    for linha in saida.splitlines():
        linha = linha.strip()

        # Pula tudo até a linha de tracinhos "--  ------  ----"
        if not dentro_da_tabela:
            if linha.startswith("--"):
                dentro_da_tabela = True
            continue

        # Ignora linhas vazias
        if not linha:
            continue

        # Separa as colunas (2 ou mais espaços)
        colunas = re.split(r"\s{2,}", linha)
        if len(colunas) < 3:
            nao_interpretadas.append(linha)
            continue

        destino, acao_direcao, origem = colunas[0], colunas[1], colunas[2]

        # "LIMIT IN" → acao="LIMIT", direcao="IN"
        partes = acao_direcao.split()
        acao = partes[0].upper()
        direcao = partes[1].upper() if len(partes) > 1 else "IN"

        if acao not in ACOES_CONHECIDAS:
            nao_interpretadas.append(linha)
            continue

        # Marca e remove o "(v6)"
        ipv6 = destino.endswith("(v6)")

        regras.append({
            "destino": destino.removesuffix(" (v6)"),
            "acao": acao,
            "direcao": direcao,
            "origem": origem.removesuffix(" (v6)"),
            "ipv6": ipv6,
        })

    return {"regras": regras, "nao_interpretadas": nao_interpretadas}


def identificar_politica_entrada(saida):
    """Devolve 'allow', 'deny' ou 'reject', ou None se não encontrar."""
    politica = re.search(
        r"^Default:\s*(allow|deny|reject)\s*\(incoming\)",
        saida,
        re.MULTILINE | re.IGNORECASE
    )
    if not politica:
        return None
    return politica.group(1).lower()


def regra_cobre_porta(destino, porta):
    """Diz se o destino de uma regra inclui a porta TCP informada."""
    alvo = destino.split(" on ")[0]        # remove " on eth0", se houver

    if alvo == "Anywhere":                 # regra vale para todas as portas
        return True

    if alvo in PERFIS_CONHECIDOS:          # perfis de aplicação, como OpenSSH
        return PERFIS_CONHECIDOS[alvo] == porta

    portas, _, protocolo = alvo.partition("/")
    if protocolo and protocolo != "tcp":   # ex.: 2222/udp não serve para SSH
        return False

    for item in portas.split(","):         # ex.: "80,443" → ["80", "443"]
        if ":" in item:                    # faixa, ex.: "6000:6007"
            inicio, fim = item.split(":", 1)
            if inicio.isdigit() and fim.isdigit() and porta.isdigit():
                if int(inicio) <= int(porta) <= int(fim):
                    return True
        elif item == porta:
            return True

    return False


def descrever_regra(regra):
    """Texto curto de uma regra, para usar como evidência."""
    return f"{regra['destino']} {regra['acao']} {regra['direcao']} de {regra['origem']}"


# ---------------------------------------------------------------
# 2. CONTROLES: cada função avalia um controle de segurança
# ---------------------------------------------------------------

def auditar_ufw(saida):
    """SEC-001 (status) e SEC-002 (política padrão de entrada)."""
    # Identifica se o UFW está ativo ou inativo.
    status = re.search(
        r"^Status:\s*(active|inactive)\s*$",
        saida,
        re.MULTILINE | re.IGNORECASE
    )

    if not status:
        return criar_resultado(
            "SEC-001", "NAO_AVALIADO",
            motivo="Não foi possível identificar o estado do UFW.",
            evidencia="Linha 'Status:' não encontrada na saída.",
        )

    if status.group(1).lower() == "inactive":
        return criar_resultado(
            "SEC-001", "ATENCAO",
            motivo="UFW está inativo. Verificar outros controles de firewall.",
            evidencia="Status: inactive",
        )

    entrada = identificar_politica_entrada(saida)

    if entrada is None:
        return criar_resultado(
            "SEC-002", "NAO_AVALIADO",
            motivo="Não foi possível identificar a política de entrada.",
            evidencia="Linha 'Default: ... (incoming)' não encontrada na saída.",
        )

    if entrada == "allow":
        return criar_resultado(
            "SEC-002", "ATENCAO",
            motivo="Política padrão permite conexões de entrada.",
            evidencia=f"Política padrão de entrada: {entrada}",
        )

    return criar_resultado(
        "SEC-002", "PASSOU",
        motivo="Política padrão de entrada é restritiva.",
        evidencia=f"Política padrão de entrada: {entrada}",
    )


def avaliar_protecao_ssh(regras, porta_ssh="2222"):
    """SEC-003: verifica se a porta do SSH tem proteção no firewall."""
    regras_ssh = [
        regra for regra in regras
        if regra["direcao"] == "IN" and regra_cobre_porta(regra["destino"], porta_ssh)
    ]

    if not regras_ssh:
        return criar_resultado(
            "SEC-003", "ATENCAO",
            motivo=f"Nenhuma regra do UFW para a porta SSH {porta_ssh}/tcp.",
            evidencia="Acesso depende apenas da política padrão.",
        )

    evidencia = "; ".join(descrever_regra(regra) for regra in regras_ssh)

    for regra in regras_ssh:
        if regra["acao"] == "ALLOW" and regra["origem"] == "Anywhere":
            return criar_resultado(
                "SEC-003", "ATENCAO",
                motivo="SSH liberado para qualquer origem sem limitação de tentativas.",
                evidencia=evidencia,
            )

    return criar_resultado(
        "SEC-003", "PASSOU",
        motivo="SSH protegido por limitação de tentativas ou origem restrita.",
        evidencia=evidencia,
    )


def avaliar_entrada_aberta(regras, politica_entrada=None):
    """SEC-004: verifica se há entradas liberadas para qualquer origem."""
    abertas = [
        regra for regra in regras
        if regra["acao"] == "ALLOW"
        and regra["direcao"] == "IN"
        and regra["origem"] == "Anywhere"
    ]

    # Com política "allow", TODA porta sem regra já está aberta.
    if politica_entrada == "allow":
        evidencia = "Política padrão de entrada: allow"
        if abertas:
            evidencia += "; " + "; ".join(descrever_regra(regra) for regra in abertas)
        return criar_resultado(
            "SEC-004", "ATENCAO",
            motivo="A política padrão já libera todas as entradas sem regra específica.",
            evidencia=evidencia,
        )

    if not abertas:
        return criar_resultado(
            "SEC-004", "PASSOU",
            motivo="Nenhuma regra libera entrada para qualquer origem.",
            evidencia="Nenhuma regra ALLOW IN de Anywhere.",
        )

    return criar_resultado(
        "SEC-004", "ATENCAO",
        motivo="Há portas liberadas para qualquer origem.",
        evidencia="; ".join(descrever_regra(regra) for regra in abertas),
    )


def avaliar_ipv6_ufw(conteudo):
    """SEC-005: verifica se o UFW também filtra IPv6 (arquivo /etc/default/ufw)."""
    ipv6 = re.search(r"^\s*IPV6\s*=\s*\"?(yes|no)\"?", conteudo, re.MULTILINE | re.IGNORECASE)

    if not ipv6:
        return criar_resultado(
            "SEC-005", "NAO_AVALIADO",
            motivo="Opção IPV6 não encontrada na configuração do UFW.",
            evidencia="Linha 'IPV6=' ausente em /etc/default/ufw.",
        )

    valor = ipv6.group(1).lower()
    if valor == "yes":
        return criar_resultado(
            "SEC-005", "PASSOU",
            motivo="UFW aplica as regras também em IPv6.",
            evidencia="IPV6=yes",
        )

    return criar_resultado(
        "SEC-005", "ATENCAO",
        motivo="UFW não filtra IPv6: serviços em IPv6 ficam sem as regras do firewall.",
        evidencia="IPV6=no",
    )


# ---------------------------------------------------------------
# 3. ORQUESTRAÇÃO: junta todos os controles do UFW
# ---------------------------------------------------------------

def auditar_ufw_completo(saida, porta_ssh="2222"):
    """Executa todos os controles do UFW e devolve sempre 4 resultados."""
    basico = auditar_ufw(saida)

    # Caso 1: UFW inativo ou estado desconhecido → regras não estão valendo
    if basico["controle"] == "SEC-001":
        if basico["resultado"] == "ATENCAO":
            motivo = "UFW inativo: as regras não estão em vigor."
        else:
            motivo = "Estado do UFW desconhecido: regras não avaliadas."

        nao_avaliados = [
            criar_resultado(controle, "NAO_AVALIADO",
                            motivo=motivo, evidencia=basico["evidencia"])
            for controle in CONTROLES_DE_REGRAS
        ]
        return [basico] + nao_avaliados

    # Caso 2: UFW ativo → avalia política e regras
    regras = extrair_regras(saida)["regras"]

    return [
        criar_resultado("SEC-001", "PASSOU",
                        motivo="UFW está ativo.", evidencia="Status: active"),
        basico,                                     # SEC-002 (política padrão)
        avaliar_protecao_ssh(regras, porta_ssh),    # SEC-003
        avaliar_entrada_aberta(regras, identificar_politica_entrada(saida)),  # SEC-004
    ]


if __name__ == "__main__":
    entrada = sys.stdin.read()
    resultados = auditar_ufw_completo(entrada)

    print(json.dumps(resultados, indent=4, ensure_ascii=False))


import json
import re
import sys

from audit.resultado import criar_resultado

ACOES_CONHECIDAS = {"ALLOW", "DENY", "REJECT", "LIMIT"}


def extrair_regras(saida):
    """Transforma a tabela de regras do 'ufw status verbose' em dados organizados."""
    regras = []
    nao_interpretadas = []
    dentro_da_tabela = False

    for linha in saida.splitlines():
        linha = linha.strip()

        # 1. Pula tudo até a linha de tracinhos "--  ------  ----"
        if not dentro_da_tabela:
            if linha.startswith("--"):
                dentro_da_tabela = True
            continue

        # 2. Ignora linhas vazias
        if not linha:
            continue

        # 3. Separa as colunas (2 ou mais espaços)
        colunas = re.split(r"\s{2,}", linha)
        if len(colunas) < 3:
            nao_interpretadas.append(linha)
            continue

        destino, acao_direcao, origem = colunas[0], colunas[1], colunas[2]

        # 4. "LIMIT IN" → acao="LIMIT", direcao="IN"
        partes = acao_direcao.split()
        acao = partes[0].upper()
        direcao = partes[1].upper() if len(partes) > 1 else "IN"

        if acao not in ACOES_CONHECIDAS:
            nao_interpretadas.append(linha)
            continue

        # 5. Marca e remove o "(v6)"
        ipv6 = destino.endswith("(v6)")

        regras.append({
            "destino": destino.removesuffix(" (v6)"),
            "acao": acao,
            "direcao": direcao,
            "origem": origem.removesuffix(" (v6)"),
            "ipv6": ipv6,
        })

    return {"regras": regras, "nao_interpretadas": nao_interpretadas}

PERFIS_CONHECIDOS = {"OpenSSH": "22"}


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


def avaliar_entrada_aberta(regras):
    """SEC-004: lista regras que liberam entrada para qualquer origem."""
    abertas = [
        regra for regra in regras
        if regra["acao"] == "ALLOW"
        and regra["direcao"] == "IN"
        and regra["origem"] == "Anywhere"
    ]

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

def auditar_ufw(saida):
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

    # Procura a política padrão de entrada.
    politica = re.search(
        r"^Default:\s*(allow|deny|reject)\s*\(incoming\)",
        saida,
        re.MULTILINE | re.IGNORECASE
    )

    if not politica:
        return criar_resultado(
            "SEC-002", "NAO_AVALIADO",
            motivo="Não foi possível identificar a política de entrada.",
            evidencia="Linha 'Default: ... (incoming)' não encontrada na saída.",
        )

    entrada = politica.group(1).lower()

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


if __name__ == "__main__":
    entrada = sys.stdin.read()
    resultado = auditar_ufw(entrada)

    print(json.dumps(resultado, indent=4, ensure_ascii=False))
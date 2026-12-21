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
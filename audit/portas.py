import re

from audit.resultado import criar_resultado

ENDERECOS_LOCAIS = ("127.", "[::1]", "localhost")
PROCESSO = re.compile(r'users:\(\("([^"]+)"')


def extrair_portas(saida):
    """Transforma a saída do 'ss -tulnp' em uma lista de portas em escuta."""
    portas = []

    for linha in saida.splitlines():
        colunas = linha.split()

        # Pula o cabeçalho e linhas incompletas
        if len(colunas) < 5 or colunas[0] not in ("tcp", "udp"):
            continue

        protocolo = colunas[0]
        endereco, _, porta = colunas[4].rpartition(":")   # divide no ÚLTIMO ":"
        processo = PROCESSO.search(linha)

        portas.append({
            "protocolo": protocolo,
            "endereco": endereco,
            "porta": porta,
            "processo": processo.group(1) if processo else "desconhecido",
            "local": endereco.startswith(ENDERECOS_LOCAIS),
        })

    return portas


def descrever_porta(item):
    return f"{item['porta']}/{item['protocolo']} ({item['processo']})"


def avaliar_portas_expostas(portas, permitidas=("22",)):
    """SEC-201: portas acessíveis pela rede além das esperadas."""
    expostas = [item for item in portas if not item["local"]]

    if not portas:
        return criar_resultado(
            "SEC-201", "NAO_AVALIADO",
            motivo="Nenhuma porta encontrada na saída do ss.",
            evidencia="Saída vazia ou em formato inesperado.",
        )

    inesperadas = [item for item in expostas if item["porta"] not in permitidas]

    # set() remove repetições (ex.: a mesma porta em IPv4 e IPv6)
    descricao_expostas = sorted({descrever_porta(item) for item in expostas})
    evidencia = "Expostas: " + (", ".join(descricao_expostas) or "nenhuma")

    if not inesperadas:
        return criar_resultado(
            "SEC-201", "PASSOU",
            motivo="Só as portas esperadas estão acessíveis pela rede.",
            evidencia=evidencia,
        )

    return criar_resultado(
        "SEC-201", "ATENCAO",
        motivo="Há portas acessíveis pela rede que não estão na lista esperada.",
        evidencia=evidencia,
    )


def avaliar_exposicao_ipv6(portas):
    """SEC-202: serviços acessíveis também por IPv6."""
    em_ipv6 = [
        item for item in portas
        if not item["local"] and (item["endereco"] in ("*", "[::]") or item["endereco"].startswith("["))
    ]

    if not em_ipv6:
        return criar_resultado(
            "SEC-202", "PASSOU",
            motivo="Nenhum serviço exposto por IPv6.",
            evidencia="Nenhuma porta em escuta em endereço IPv6 ou '*'.",
        )

    return criar_resultado(
        "SEC-202", "ATENCAO",
        motivo="Serviços acessíveis por IPv6: confirmar se o firewall também cobre IPv6.",
        evidencia="; ".join(sorted({descrever_porta(item) for item in em_ipv6})),
    )


def auditar_portas(saida, permitidas=("22",)):
    """Executa os controles de portas e devolve sempre 2 resultados."""
    portas = extrair_portas(saida)
    return [
        avaliar_portas_expostas(portas, permitidas),
        avaliar_exposicao_ipv6(portas),
    ]

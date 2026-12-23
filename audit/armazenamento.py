from audit.resultado import criar_resultado

LIMITE_ATENCAO = 80     # % de uso a partir do qual vira ATENÇÃO
LIMITE_FALHA = 90       # % de uso a partir do qual vira FALHOU
MINIMO_VAR_GB = 20      # critério do projeto (ajustável) para hospedar o MISP

# Opções recomendadas pelo CIS Ubuntu 24.04 (seção 1.1.2) para cada caminho
OPCOES_ESPERADAS = {
    "/tmp": {"nodev", "nosuid", "noexec"},
    "/var": {"nodev", "nosuid"},
    "/var/tmp": {"nodev", "nosuid", "noexec"},
    "/var/log": {"nodev", "nosuid", "noexec"},
    "/var/log/audit": {"nodev", "nosuid", "noexec"},
    "/home": {"nodev", "nosuid"},
}


def extrair_df(saida):
    """Transforma a saída do 'df -P -k' em {ponto_de_montagem: {"uso": %, "livre_gb": GB}}."""
    particoes = {}
    for linha in saida.splitlines()[1:]:          # [1:] pula o cabeçalho
        colunas = linha.split()
        if len(colunas) < 6 or not colunas[4].endswith("%"):
            continue
        particoes[colunas[5]] = {
            "uso": int(colunas[4].rstrip("%")),
            "livre_gb": round(int(colunas[3]) / 1024 / 1024, 1),   # KB → GB
        }
    return particoes


def extrair_findmnt(linha):
    """'/tmp tmpfs rw,nosuid,...' → {"alvo": "/tmp", "tipo": "tmpfs", "opcoes": {...}}"""
    colunas = linha.split()
    if len(colunas) < 3:
        return None
    return {"alvo": colunas[0], "tipo": colunas[1], "opcoes": set(colunas[2].split(","))}


def avaliar_uso_disco(particoes):
    """SEC-401: nenhuma partição perto de encher."""
    if not particoes:
        return criar_resultado("SEC-401", "NAO_AVALIADO",
                               motivo="Não foi possível ler o uso de disco.",
                               evidencia="Saída do df vazia ou inesperada.")

    evidencia = "; ".join(f"{ponto} {dados['uso']}%" for ponto, dados in sorted(particoes.items()))
    maior = max(dados["uso"] for dados in particoes.values())

    if maior >= LIMITE_FALHA:
        return criar_resultado("SEC-401", "FALHOU",
                               motivo=f"Partição com {maior}% de uso: risco de parar serviços e logs.",
                               evidencia=evidencia)
    if maior >= LIMITE_ATENCAO:
        return criar_resultado("SEC-401", "ATENCAO",
                               motivo=f"Partição com {maior}% de uso.", evidencia=evidencia)
    return criar_resultado("SEC-401", "PASSOU",
                           motivo=f"Todas as partições abaixo de {LIMITE_ATENCAO}% de uso.",
                           evidencia=evidencia)


def avaliar_espaco_var(particoes):
    """SEC-402: espaço livre em /var para os dados do MISP e do banco."""
    # Se /var não for partição separada, o espaço é o da raiz "/"
    var = particoes.get("/var") or particoes.get("/")
    if var is None:
        return criar_resultado("SEC-402", "NAO_AVALIADO",
                               motivo="Não foi possível identificar o espaço de /var.",
                               evidencia="Nem /var nem / na saída do df.")

    evidencia = f"/var com {var['livre_gb']} GB livres (critério do projeto: {MINIMO_VAR_GB} GB)."
    if var["livre_gb"] >= MINIMO_VAR_GB:
        return criar_resultado("SEC-402", "PASSOU",
                               motivo="Espaço em /var suficiente para o MISP.", evidencia=evidencia)
    return criar_resultado("SEC-402", "ATENCAO",
                           motivo="Pouco espaço em /var para o banco e os anexos do MISP.",
                           evidencia=evidencia)


def avaliar_particoes_separadas(montagens):
    """SEC-403: caminhos sensíveis em partições separadas."""
    juntos = [caminho for caminho, info in montagens.items()
              if info is None or info["alvo"] != caminho]
    if not montagens:
        return criar_resultado("SEC-403", "NAO_AVALIADO",
                               motivo="Não foi possível ler os pontos de montagem.",
                               evidencia="findmnt sem resultados.")
    if not juntos:
        return criar_resultado("SEC-403", "PASSOU",
                               motivo="Caminhos sensíveis em partições separadas.",
                               evidencia=", ".join(sorted(montagens)))
    return criar_resultado("SEC-403", "ATENCAO",
                           motivo="Alguns caminhos não estão em partição separada.",
                           evidencia="Sem partição própria: " + ", ".join(sorted(juntos)))


def avaliar_opcoes_montagem(montagens):
    """SEC-404: opções nodev/nosuid/noexec onde recomendado."""
    faltando = []
    for caminho, esperadas in OPCOES_ESPERADAS.items():
        info = montagens.get(caminho)
        if info is None or info["alvo"] != caminho:
            continue          # sem partição própria: já apontado no SEC-403
        ausentes = esperadas - info["opcoes"]       # diferença de conjuntos
        if ausentes:
            faltando.append(f"{caminho} sem {','.join(sorted(ausentes))}")

    if not montagens:
        return criar_resultado("SEC-404", "NAO_AVALIADO",
                               motivo="Não foi possível ler as opções de montagem.",
                               evidencia="findmnt sem resultados.")
    if not faltando:
        return criar_resultado("SEC-404", "PASSOU",
                               motivo="Opções de montagem restritivas aplicadas.",
                               evidencia="nodev/nosuid/noexec conforme recomendado.")
    return criar_resultado("SEC-404", "ATENCAO",
                           motivo="Faltam opções de montagem restritivas.",
                           evidencia="; ".join(faltando))

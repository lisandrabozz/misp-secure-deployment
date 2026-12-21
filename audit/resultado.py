RESULTADOS_VALIDOS = {"PASSOU", "ATENCAO", "FALHOU", "NAO_AVALIADO"}


def criar_resultado(controle, resultado, motivo, evidencia=""):
    """Monta um resultado de auditoria sempre com os mesmos 4 campos."""
    if resultado not in RESULTADOS_VALIDOS:
        raise ValueError(f"Resultado inválido: {resultado}")

    return {
        "controle": controle,
        "resultado": resultado,
        "evidencia": evidencia,
        "motivo": motivo,
    }
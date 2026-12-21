import json
import re
import sys

from audit.resultado import criar_resultado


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
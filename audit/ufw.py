import json
import re
import sys


def auditar_ufw(saida):
    # Identifica se o UFW está ativo ou inativo.
    status = re.search(
        r"^Status:\s*(active|inactive)\s*$",
        saida,
        re.MULTILINE | re.IGNORECASE
    )

    if not status:
        return {
            "controle": "SEC-001",
            "resultado": "NAO_AVALIADO",
            "motivo": "Não foi possível identificar o estado do UFW."
        }

    if status.group(1).lower() == "inactive":
        return {
            "controle": "SEC-001",
            "resultado": "ATENCAO",
            "motivo": "UFW está inativo. Verificar outros controles de firewall."
        }

    # Procura a política padrão de entrada.
    politica = re.search(
        r"^Default:\s*(allow|deny|reject)\s*\(incoming\)",
        saida,
        re.MULTILINE | re.IGNORECASE
    )

    if not politica:
        return {
            "controle": "SEC-002",
            "resultado": "NAO_AVALIADO",
            "motivo": "Não foi possível identificar a política de entrada."
        }

    entrada = politica.group(1).lower()

    return {
        "controle": "SEC-002",
        "resultado": "ATENCAO" if entrada == "allow" else "PASSOU",
        "evidencia": f"Política padrão de entrada: {entrada}",
        "motivo": (
            "Política padrão permite conexões de entrada."
            if entrada == "allow"
            else "Política padrão de entrada é restritiva."
        )
    }


if __name__ == "__main__":
    entrada = sys.stdin.read()
    resultado = auditar_ufw(entrada)

    print(json.dumps(resultado, indent=4, ensure_ascii=False))
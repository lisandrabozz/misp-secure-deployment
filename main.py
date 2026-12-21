import json
import os
import subprocess

from audit.resultado import criar_resultado
from audit.ufw import CONTROLES_DE_REGRAS, auditar_ufw_completo

CONTROLE_UFW = "SEC-001"


# ---------------------------------------------------------------
# 1. COLETA: só executa o comando e devolve o texto ou o erro
# ---------------------------------------------------------------

def executar_ufw():
    """Executa 'ufw status verbose'.

    Devolve uma tupla (saida, erro):
      - deu certo  → (texto da saída, None)
      - deu errado → (None, resultado NAO_AVALIADO explicando a causa)
    """
    try:
        processo = subprocess.run(
            ["sudo", "-n", "ufw", "status", "verbose"],
            capture_output=True,   # guarda o que o comando imprimir
            text=True,             # devolve texto (str), não bytes
            timeout=10,            # desiste após 10 segundos
            check=False,           # não lança erro se o comando falhar; tratamos abaixo
            env={**os.environ, "LC_ALL": "C"},  # saída em inglês
        )
    except FileNotFoundError:
        return None, criar_resultado(
            CONTROLE_UFW, "NAO_AVALIADO",
            motivo="Comando necessário não encontrado.",
            evidencia="O programa 'sudo' não foi encontrado no sistema.",
        )
    except subprocess.TimeoutExpired:
        return None, criar_resultado(
            CONTROLE_UFW, "NAO_AVALIADO",
            motivo="Tempo limite excedido.",
            evidencia="O comando não respondeu em 10 segundos.",
        )

    if processo.returncode != 0:
        erro = processo.stderr.strip()

        if "password is required" in erro or "interactive authentication" in erro:
            motivo = "O sudo exige senha para consultar o UFW."
        else:
            motivo = "Não foi possível consultar o UFW."

        return None, criar_resultado(
            CONTROLE_UFW, "NAO_AVALIADO",
            motivo=motivo,
            evidencia=erro[:200],
        )

    return processo.stdout, None


# ---------------------------------------------------------------
# 2. ORQUESTRAÇÃO: junta coleta e análise, sempre devolve uma lista
# ---------------------------------------------------------------

def auditar_firewall(porta_ssh="2222"):
    """Coleta e analisa o UFW. Devolve SEMPRE uma lista com 4 resultados."""
    saida, erro = executar_ufw()

    if erro:
        nao_avaliados = [
            criar_resultado(controle, "NAO_AVALIADO",
                            motivo="Coleta do UFW falhou: regras não avaliadas.",
                            evidencia=erro["motivo"])
            for controle in CONTROLES_DE_REGRAS
        ]
        return [erro] + nao_avaliados

    return auditar_ufw_completo(saida, porta_ssh)


def main():
    resultados = auditar_firewall()
    print(json.dumps(resultados, indent=4, ensure_ascii=False))


if __name__ == "__main__":
    main()

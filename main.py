import json
import os
import subprocess

from audit.ufw import auditar_ufw


def coletar_ufw():
    """Executa 'ufw status verbose' e entrega a saída para a análise."""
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
        return {"resultado": "NAO_AVALIADO",
                "motivo": "Comando necessário não encontrado."}
    except subprocess.TimeoutExpired:
        return {"resultado": "NAO_AVALIADO",
                "motivo": "Tempo limite excedido."}

    if processo.returncode != 0:
        return {"resultado": "NAO_AVALIADO",
                "motivo": "Não foi possível consultar o UFW."}

    return auditar_ufw(processo.stdout)


def main():
    resultado = coletar_ufw()
    print(json.dumps(resultado, indent=4, ensure_ascii=False))


if __name__ == "__main__":
    main()
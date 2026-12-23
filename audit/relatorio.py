import json
import os
import socket
from collections import Counter
from datetime import datetime

VERSAO_FERRAMENTA = "0.1.0"
SITUACOES = ("PASSOU", "ATENCAO", "FALHOU", "NAO_AVALIADO")


def gerar_relatorio(resultados, agora=None, hostname=None):
    """Monta o relatório consolidado: metadados + resumo + resultados."""
    agora = agora or datetime.now()
    contagem = Counter(resultado["resultado"] for resultado in resultados)

    return {
        "ferramenta": "misp-secure-deployment/audit",
        "versao": VERSAO_FERRAMENTA,
        "data": agora.isoformat(timespec="seconds"),
        "hostname": hostname or socket.gethostname(),
        "aviso": ("Verificações próprias baseadas em boas práticas (CIS, NIST). "
                  "Não constitui certificação de conformidade."),
        "resumo": {situacao: contagem.get(situacao, 0) for situacao in SITUACOES},
        "total": len(resultados),
        "resultados": resultados,
    }


def salvar_relatorio(relatorio, pasta="relatorios"):
    """Grava o relatório em JSON com permissão 600 (só o dono lê). Devolve o caminho."""
    os.makedirs(pasta, mode=0o700, exist_ok=True)

    data = relatorio["data"].replace(":", "").replace("-", "")
    caminho = os.path.join(pasta, f"auditoria-{relatorio['hostname']}-{data}.json")

    # os.open com 0o600 cria o arquivo JÁ protegido (sem instante em que outros possam ler)
    descritor = os.open(caminho, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descritor, "w", encoding="utf-8") as arquivo:
        json.dump(relatorio, arquivo, indent=4, ensure_ascii=False)

    return caminho

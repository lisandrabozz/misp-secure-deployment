import glob
import json
import os
import subprocess
import time
from datetime import datetime

from audit.armazenamento import (
    OPCOES_ESPERADAS,
    avaliar_espaco_var,
    avaliar_opcoes_montagem,
    avaliar_particoes_separadas,
    avaliar_uso_disco,
    extrair_df,
    extrair_findmnt,
)
from audit.atualizacoes import (
    avaliar_atualizacao_automatica,
    avaliar_atualizacoes_seguranca,
    avaliar_idade_lista,
    avaliar_reinicio,
    extrair_atualizacoes,
)
from audit.portas import auditar_portas
from audit.relatorio import gerar_relatorio, salvar_relatorio
from audit.resultado import criar_resultado
from audit.ssh import auditar_ssh, extrair_config_sshd, valor
from audit.ufw import CONTROLES_DE_REGRAS, auditar_ufw_completo, avaliar_ipv6_ufw

CONTROLE_UFW = "SEC-001"
CONTROLE_SSH = "SEC-101"
CONTROLE_PORTAS = "SEC-201"
CONTROLES_SSH_RESTANTES = ("SEC-102", "SEC-103", "SEC-104", "SEC-105", "SEC-106", "SEC-107")
PORTA_SSH_PADRAO = "22"   # porta padrão do OpenSSH, usada se não for possível ler a real


# ---------------------------------------------------------------
# 1. COLETA: só executa comandos e devolve o texto ou o erro
# ---------------------------------------------------------------

def executar_com_sudo(comando, controle, usar_sudo=True):
    """Executa um comando, por padrão com 'sudo -n' (sem pedir senha).

    Devolve uma tupla (saida, erro):
      - deu certo  → (texto da saída, None)
      - deu errado → (None, resultado NAO_AVALIADO explicando a causa)
    """
    nome = comando[0]
    try:
        processo = subprocess.run(
            ["sudo", "-n", *comando] if usar_sudo else comando,
            capture_output=True,   # guarda o que o comando imprimir
            text=True,             # devolve texto (str), não bytes
            timeout=10,            # desiste após 10 segundos
            check=False,           # não lança erro se o comando falhar; tratamos abaixo
            env={**os.environ, "LC_ALL": "C"},  # saída em inglês
        )
    except FileNotFoundError:
        return None, criar_resultado(
            controle, "NAO_AVALIADO",
            motivo="Comando necessário não encontrado.",
            evidencia=f"O programa '{'sudo' if usar_sudo else nome}' não foi encontrado no sistema.",
        )
    except subprocess.TimeoutExpired:
        return None, criar_resultado(
            controle, "NAO_AVALIADO",
            motivo="Tempo limite excedido.",
            evidencia=f"O comando '{nome}' não respondeu em 10 segundos.",
        )

    if processo.returncode != 0:
        erro = processo.stderr.strip()

        if "password is required" in erro or "interactive authentication" in erro:
            motivo = f"O sudo exige senha para executar '{nome}'."
        else:
            motivo = f"Não foi possível executar '{nome}'."

        return None, criar_resultado(
            controle, "NAO_AVALIADO",
            motivo=motivo,
            evidencia=erro[:200],
        )

    return processo.stdout, None


def executar_ufw():
    return executar_com_sudo(["ufw", "status", "verbose"], CONTROLE_UFW)


def executar_sshd():
    return executar_com_sudo(["sshd", "-T"], CONTROLE_SSH)


def executar_ss():
    return executar_com_sudo(["ss", "-tulnp"], CONTROLE_PORTAS)


def executar_apt_list():
    # Não precisa de sudo: só lê a lista de pacotes já baixada.
    return executar_com_sudo(["apt", "list", "--upgradable"], "SEC-301", usar_sudo=False)


def verificar_reinicio():
    """Devolve (True/False, data) ou (None, None) se não for possível verificar."""
    caminho = "/var/run/reboot-required"
    try:
        if not os.path.exists(caminho):
            return False, None
        data = datetime.fromtimestamp(os.path.getmtime(caminho)).strftime("%Y-%m-%d")
        return True, data
    except OSError:
        return None, None


def idade_lista_pacotes():
    """Dias desde a última atualização da lista de pacotes, ou None."""
    arquivos = glob.glob("/var/lib/apt/lists/*InRelease")
    if not arquivos:
        return None
    mais_recente = max(os.path.getmtime(arquivo) for arquivo in arquivos)
    return int((time.time() - mais_recente) // 86400)   # 86400 segundos = 1 dia


def ler_arquivo(caminho, controle):
    """Lê um arquivo de configuração SEM sudo. Devolve (conteudo, erro)."""
    try:
        with open(caminho, encoding="utf-8") as arquivo:
            return arquivo.read(), None
    except (FileNotFoundError, PermissionError) as excecao:
        return None, criar_resultado(
            controle, "NAO_AVALIADO",
            motivo=f"Não foi possível ler {caminho}.",
            evidencia=type(excecao).__name__,
        )


def nao_avaliados(controles, erro, modulo):
    """Resultados NAO_AVALIADO para os controles que dependiam de uma coleta que falhou."""
    return [
        criar_resultado(controle, "NAO_AVALIADO",
                        motivo=f"Coleta do {modulo} falhou: controle não avaliado.",
                        evidencia=erro["motivo"])
        for controle in controles
    ]


# ---------------------------------------------------------------
# 2. ORQUESTRAÇÃO: junta coleta e análise, sempre devolve listas
# ---------------------------------------------------------------

def auditar_firewall(porta_ssh="2222"):
    """Coleta e analisa o UFW. Devolve SEMPRE uma lista com 4 resultados."""
    saida, erro = executar_ufw()

    if erro:
        return [erro] + nao_avaliados(CONTROLES_DE_REGRAS, erro, "UFW")

    return auditar_ufw_completo(saida, porta_ssh)


def auditar_ipv6_ufw():
    """Lê /etc/default/ufw e avalia o SEC-005."""
    conteudo, erro = ler_arquivo("/etc/default/ufw", "SEC-005")
    if erro:
        return [erro]
    return [avaliar_ipv6_ufw(conteudo)]


def auditar_servico_ssh():
    """Coleta e analisa o SSH. Devolve (lista com 7 resultados, porta do SSH)."""
    saida, erro = executar_sshd()

    if erro:
        resultados = [erro] + nao_avaliados(CONTROLES_SSH_RESTANTES, erro, "SSH")
        return resultados, PORTA_SSH_PADRAO

    config = extrair_config_sshd(saida)
    porta = valor(config, "port") or PORTA_SSH_PADRAO
    return auditar_ssh(config), porta


def auditar_rede(porta_ssh):
    """Coleta e analisa as portas em escuta. Devolve SEMPRE uma lista com 2 resultados."""
    saida, erro = executar_ss()

    if erro:
        return [erro] + nao_avaliados(("SEC-202",), erro, "ss")

    return auditar_portas(saida, permitidas=(porta_ssh,))


def auditar_servidor():
    """Executa todas as auditorias. O SSH vem primeiro porque informa a porta aos outros."""
    resultados_ssh, porta_ssh = auditar_servico_ssh()
    resultados_firewall = auditar_firewall(porta_ssh)
    resultados_rede = auditar_rede(porta_ssh)
    return (resultados_firewall + auditar_ipv6_ufw() + resultados_ssh
            + resultados_rede + auditar_atualizacoes() + auditar_armazenamento())


def auditar_atualizacoes():
    """Coleta e analisa atualizações. Devolve SEMPRE uma lista com 4 resultados."""
    saida, erro = executar_apt_list()
    if erro:
        resultado_301 = erro
    else:
        resultado_301 = avaliar_atualizacoes_seguranca(extrair_atualizacoes(saida))

    pendente, desde = verificar_reinicio()
    conteudo_auto, _ = ler_arquivo("/etc/apt/apt.conf.d/20auto-upgrades", "SEC-303")

    return [
        resultado_301,
        avaliar_reinicio(pendente, desde),
        avaliar_atualizacao_automatica(conteudo_auto),
        avaliar_idade_lista(idade_lista_pacotes()),
    ]


def auditar_armazenamento():
    """Coleta e analisa disco e montagens (sem sudo). Devolve SEMPRE 4 resultados."""
    saida_df, _ = executar_com_sudo(["df", "-P", "-k", "-x", "tmpfs", "-x", "devtmpfs", "-x", "efivarfs"],
                                    "SEC-401", usar_sudo=False)
    particoes = extrair_df(saida_df) if saida_df else {}

    montagens = {}
    for caminho in OPCOES_ESPERADAS:
        saida, _ = executar_com_sudo(["findmnt", "-no", "TARGET,FSTYPE,OPTIONS", "-T", caminho],
                                     "SEC-403", usar_sudo=False)
        if saida:
            montagens[caminho] = extrair_findmnt(saida.strip())

    return [
        avaliar_uso_disco(particoes),
        avaliar_espaco_var(particoes),
        avaliar_particoes_separadas(montagens),
        avaliar_opcoes_montagem(montagens),
    ]


def main():
    relatorio = gerar_relatorio(auditar_servidor())
    caminho = salvar_relatorio(relatorio)

    # Na tela, só o resumo. O detalhe completo fica no arquivo protegido.
    print(f"Auditoria de {relatorio['hostname']} em {relatorio['data']}")
    for situacao, quantidade in relatorio["resumo"].items():
        print(f"  {situacao:<13} {quantidade}")
    print(f"Relatório salvo em: {caminho} (permissão 600)")


if __name__ == "__main__":
    main()




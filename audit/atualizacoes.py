import re

from audit.resultado import criar_resultado

LIMITE_IDADE_LISTA_DIAS = 7
MAXIMO_NOMES_NA_EVIDENCIA = 10


def extrair_atualizacoes(saida):
    """Transforma a saída do 'apt list --upgradable' em uma lista de pacotes."""
    pacotes = []

    for linha in saida.splitlines():
        # Linhas válidas têm o formato "nome/origens versão arquitetura [upgradable from: ...]"
        if "/" not in linha or "upgradable" not in linha:
            continue

        nome, _, resto = linha.partition("/")
        origens = resto.split()[0].split(",")      # "noble-updates,noble-security" → lista

        pacotes.append({
            "nome": nome,
            "seguranca": any(origem.endswith("-security") for origem in origens),
        })

    return pacotes


def avaliar_atualizacoes_seguranca(pacotes):
    """SEC-301: atualizações de segurança pendentes."""
    seguranca = [pacote["nome"] for pacote in pacotes if pacote["seguranca"]]

    if not seguranca:
        return criar_resultado(
            "SEC-301", "PASSOU",
            motivo="Nenhuma atualização de segurança pendente.",
            evidencia=f"{len(pacotes)} atualizações pendentes no total, nenhuma de segurança.",
        )

    exemplos = ", ".join(seguranca[:MAXIMO_NOMES_NA_EVIDENCIA])
    if len(seguranca) > MAXIMO_NOMES_NA_EVIDENCIA:
        exemplos += ", ..."

    return criar_resultado(
        "SEC-301", "ATENCAO",
        motivo=f"{len(seguranca)} atualizações de segurança pendentes.",
        evidencia=f"{len(pacotes)} pendentes no total. Segurança: {exemplos}",
    )


def avaliar_reinicio(reinicio_pendente, desde=None):
    """SEC-302: reinício pendente após atualizações."""
    if reinicio_pendente is None:
        return criar_resultado(
            "SEC-302", "NAO_AVALIADO",
            motivo="Não foi possível verificar se há reinício pendente.",
            evidencia="Verificação de /var/run/reboot-required falhou.",
        )

    if not reinicio_pendente:
        return criar_resultado(
            "SEC-302", "PASSOU",
            motivo="Nenhum reinício pendente.",
            evidencia="/var/run/reboot-required não existe.",
        )

    return criar_resultado(
        "SEC-302", "ATENCAO",
        motivo="Atualizações instaladas só terão efeito completo após reiniciar.",
        evidencia=f"/var/run/reboot-required existe desde {desde or 'data desconhecida'}.",
    )


def opcao_apt_ativa(conteudo, opcao):
    """Procura uma linha como: APT::Periodic::<opcao> "1";"""
    padrao = rf'^\s*APT::Periodic::{opcao}\s+"(\d+)"'
    encontrado = re.search(padrao, conteudo, re.MULTILINE)
    return encontrado is not None and encontrado.group(1) != "0"


def avaliar_atualizacao_automatica(conteudo):
    """SEC-303: atualização automática de segurança (unattended-upgrades)."""
    if conteudo is None:
        return criar_resultado(
            "SEC-303", "ATENCAO",
            motivo="Atualização automática não configurada.",
            evidencia="/etc/apt/apt.conf.d/20auto-upgrades não encontrado.",
        )

    listas = opcao_apt_ativa(conteudo, "Update-Package-Lists")
    instalar = opcao_apt_ativa(conteudo, "Unattended-Upgrade")
    evidencia = f"Update-Package-Lists={'1' if listas else '0'}; Unattended-Upgrade={'1' if instalar else '0'}"

    if listas and instalar:
        return criar_resultado(
            "SEC-303", "PASSOU",
            motivo="Atualização automática de segurança ativada.",
            evidencia=evidencia,
        )

    return criar_resultado(
        "SEC-303", "ATENCAO",
        motivo="Atualização automática de segurança desativada ou incompleta.",
        evidencia=evidencia,
    )


def avaliar_idade_lista(idade_dias):
    """SEC-304: a lista de pacotes está recente? (se não, o SEC-301 pode estar desatualizado)"""
    if idade_dias is None:
        return criar_resultado(
            "SEC-304", "NAO_AVALIADO",
            motivo="Não foi possível verificar a data da lista de pacotes.",
            evidencia="/var/lib/apt/lists inacessível ou vazio.",
        )

    evidencia = f"Lista de pacotes atualizada há {idade_dias} dia(s)."
    if idade_dias <= LIMITE_IDADE_LISTA_DIAS:
        return criar_resultado(
            "SEC-304", "PASSOU",
            motivo="Lista de pacotes recente.", evidencia=evidencia,
        )

    return criar_resultado(
        "SEC-304", "ATENCAO",
        motivo="Lista de pacotes antiga: atualizações recentes podem não aparecer no SEC-301.",
        evidencia=evidencia,
    )

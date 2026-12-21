def extrair_config_sshd(saida):
    """Transforma a saída do 'sshd -T' em um dicionário: opção → lista de valores."""
    config = {}

    for linha in saida.splitlines():
        linha = linha.strip()
        if not linha:
            continue

        # Separa só no PRIMEIRO espaço: "allowusers admin suporte" → ["allowusers", "admin suporte"]
        partes = linha.split(maxsplit=1)
        nome = partes[0].lower()
        valor = partes[1] if len(partes) > 1 else ""

        config.setdefault(nome, []).append(valor)

    return config
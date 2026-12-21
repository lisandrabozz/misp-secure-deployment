import unittest

from audit.ssh import auditar_ssh

CONTROLES_SSH = ["SEC-101", "SEC-102", "SEC-103", "SEC-104", "SEC-105", "SEC-106", "SEC-107"]


def config_vm(**mudancas):
    """Configuração igual à da VM (fictícia), com as mudanças pedidas no teste."""
    config = {
        "port": ["2222"],
        "permitrootlogin": ["no"],
        "passwordauthentication": ["no"],
        "kbdinteractiveauthentication": ["no"],
        "permitemptypasswords": ["no"],
        "maxauthtries": ["4"],
        "logingracetime": ["60"],
        "x11forwarding": ["no"],
        "allowtcpforwarding": ["no"],
        "allowusers": ["admin"],
    }
    for nome, valor in mudancas.items():
        if valor is None:
            config.pop(nome, None)       # None = "a opção não aparece na saída"
        else:
            config[nome] = [valor]
    return config


def resultado_de(resultados, controle):
    """Procura na lista o resultado de um controle específico."""
    for resultado in resultados:
        if resultado["controle"] == controle:
            return resultado["resultado"]
    return None


class TestAuditoriaSSH(unittest.TestCase):

    def test_sempre_7_controles_em_ordem(self):
        controles = [r["controle"] for r in auditar_ssh(config_vm())]
        self.assertEqual(controles, CONTROLES_SSH)

    def test_cenario_da_vm_passa_em_tudo(self):
        situacoes = [r["resultado"] for r in auditar_ssh(config_vm())]
        self.assertEqual(situacoes, ["PASSOU"] * 7)

    def test_casos_de_cada_controle(self):
        casos = [
            # (mudança na configuração,                  controle,  esperado)
            ({"permitrootlogin": "yes"},                  "SEC-101", "FALHOU"),
            ({"permitrootlogin": "prohibit-password"},    "SEC-101", "ATENCAO"),
            ({"passwordauthentication": "yes"},           "SEC-102", "ATENCAO"),
            ({"kbdinteractiveauthentication": "yes"},     "SEC-102", "ATENCAO"),
            ({"permitemptypasswords": "yes"},             "SEC-103", "FALHOU"),
            ({"maxauthtries": "6"},                       "SEC-104", "ATENCAO"),
            ({"logingracetime": "120"},                   "SEC-105", "ATENCAO"),
            ({"logingracetime": "0"},                     "SEC-105", "ATENCAO"),
            ({"x11forwarding": "yes"},                    "SEC-106", "ATENCAO"),
            ({"allowtcpforwarding": "yes"},               "SEC-106", "ATENCAO"),
            ({"allowusers": None},                        "SEC-107", "ATENCAO"),
        ]
        for mudanca, controle, esperado in casos:
            with self.subTest(mudanca=mudanca):
                resultados = auditar_ssh(config_vm(**mudanca))
                self.assertEqual(resultado_de(resultados, controle), esperado)

    def test_allowgroups_tambem_restringe_acesso(self):
        config = config_vm(allowusers=None, allowgroups="sshusers")
        self.assertEqual(resultado_de(auditar_ssh(config), "SEC-107"), "PASSOU")

    def test_opcao_ausente_nao_e_avaliada(self):
        casos = [
            ("permitrootlogin", "SEC-101"),
            ("maxauthtries", "SEC-104"),
            ("logingracetime", "SEC-105"),
        ]
        for opcao, controle in casos:
            with self.subTest(opcao=opcao):
                resultados = auditar_ssh(config_vm(**{opcao: None}))
                self.assertEqual(resultado_de(resultados, controle), "NAO_AVALIADO")

    def test_valor_numerico_invalido_nao_quebra(self):
        resultados = auditar_ssh(config_vm(maxauthtries="abc"))
        self.assertEqual(resultado_de(resultados, "SEC-104"), "NAO_AVALIADO")


if __name__ == "__main__":
    unittest.main()

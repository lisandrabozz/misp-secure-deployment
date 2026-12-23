import unittest

from audit.atualizacoes import (
    avaliar_atualizacao_automatica,
    avaliar_atualizacoes_seguranca,
    avaliar_idade_lista,
    avaliar_reinicio,
    extrair_atualizacoes,
)

SAIDA_APT_FICTICIA = (
    "Listing...\n"
    "apparmor/noble-updates 4.0.1-0ubuntu0.24.04.9 amd64 [upgradable from: 4.0.1-0ubuntu0.24.04.6]\n"
    "liberror-perl/noble-updates,noble-security 0.17029-2ubuntu0.1 all [upgradable from: 0.17029-2]\n"
    "libheif-plugin-aomdec/noble-security 1.17.6-1ubuntu4.12 amd64 [upgradable from: 1.17.6-1ubuntu4.11]\n"
)

AUTO_ATIVADO = (
    'APT::Periodic::Update-Package-Lists "1";\n'
    'APT::Periodic::Unattended-Upgrade "1";\n'
)


class TestExtrairAtualizacoes(unittest.TestCase):

    def test_ignora_listing_e_marca_seguranca(self):
        pacotes = extrair_atualizacoes(SAIDA_APT_FICTICIA)
        self.assertEqual(pacotes, [
            {"nome": "apparmor", "seguranca": False},
            {"nome": "liberror-perl", "seguranca": True},
            {"nome": "libheif-plugin-aomdec", "seguranca": True},
        ])

    def test_nada_pendente(self):
        self.assertEqual(extrair_atualizacoes("Listing...\n"), [])


class TestControlesAtualizacoes(unittest.TestCase):

    def test_seguranca_pendente(self):
        resultado = avaliar_atualizacoes_seguranca(extrair_atualizacoes(SAIDA_APT_FICTICIA))
        self.assertEqual(resultado["controle"], "SEC-301")
        self.assertEqual(resultado["resultado"], "ATENCAO")
        self.assertIn("2 atualizações de segurança", resultado["motivo"])
        self.assertIn("liberror-perl", resultado["evidencia"])

    def test_sem_seguranca_pendente(self):
        pacotes = [{"nome": "apparmor", "seguranca": False}]
        self.assertEqual(avaliar_atualizacoes_seguranca(pacotes)["resultado"], "PASSOU")

    def test_reinicio(self):
        casos = [((True, "2026-12-09"), "ATENCAO"), ((False, None), "PASSOU"), ((None, None), "NAO_AVALIADO")]
        for (pendente, desde), esperado in casos:
            with self.subTest(pendente=pendente):
                self.assertEqual(avaliar_reinicio(pendente, desde)["resultado"], esperado)

    def test_atualizacao_automatica(self):
        casos = [
            (AUTO_ATIVADO, "PASSOU"),
            (AUTO_ATIVADO.replace('Upgrade "1"', 'Upgrade "0"'), "ATENCAO"),
            (None, "ATENCAO"),
        ]
        for conteudo, esperado in casos:
            with self.subTest(conteudo=conteudo):
                self.assertEqual(avaliar_atualizacao_automatica(conteudo)["resultado"], esperado)

    def test_idade_lista(self):
        casos = [(1, "PASSOU"), (7, "PASSOU"), (30, "ATENCAO"), (None, "NAO_AVALIADO")]
        for dias, esperado in casos:
            with self.subTest(dias=dias):
                self.assertEqual(avaliar_idade_lista(dias)["resultado"], esperado)


if __name__ == "__main__":
    unittest.main()

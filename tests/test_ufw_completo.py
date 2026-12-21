import unittest

from audit.ufw import auditar_ufw_completo

SAIDA_VM_FICTICIA = (
    "Status: active\n"
    "Logging: on (low)\n"
    "Default: allow (incoming), allow (outgoing), disabled (routed)\n"
    "New profiles: skip\n"
    "\n"
    "To                         Action      From\n"
    "--                         ------      ----\n"
    "2222/tcp                   LIMIT IN    Anywhere\n"
)


class TestAuditoriaCompleta(unittest.TestCase):

    def test_sempre_4_controles_em_ordem(self):
        for saida in [SAIDA_VM_FICTICIA, "Status: inactive\n", "texto qualquer"]:
            with self.subTest(saida=saida[:20]):
                resultados = auditar_ufw_completo(saida)
                controles = [r["controle"] for r in resultados]
                self.assertEqual(controles, ["SEC-001", "SEC-002", "SEC-003", "SEC-004"])

    def test_cenario_da_vm(self):
        resultados = auditar_ufw_completo(SAIDA_VM_FICTICIA)
        situacoes = [r["resultado"] for r in resultados]
        self.assertEqual(situacoes, ["PASSOU", "ATENCAO", "PASSOU", "ATENCAO"])

    def test_ufw_inativo_nao_avalia_regras(self):
        resultados = auditar_ufw_completo("Status: inactive\n")
        self.assertEqual(resultados[0]["resultado"], "ATENCAO")
        for resultado in resultados[1:]:
            self.assertEqual(resultado["resultado"], "NAO_AVALIADO")

    def test_porta_ssh_configuravel(self):
        saida = SAIDA_VM_FICTICIA.replace("2222/tcp", "22/tcp")
        com_porta_certa = auditar_ufw_completo(saida, porta_ssh="22")
        com_porta_errada = auditar_ufw_completo(saida, porta_ssh="2222")
        self.assertEqual(com_porta_certa[2]["resultado"], "PASSOU")
        self.assertEqual(com_porta_errada[2]["resultado"], "ATENCAO")


if __name__ == "__main__":
    unittest.main()

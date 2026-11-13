import unittest

from audit.ufw import auditar_ufw


class TestAuditoriaUFW(unittest.TestCase):

    def test_firewall_ativo_entrada_permitida(self):
        saida = """
Status: active
Default: allow (incoming), allow (outgoing), disabled (routed)
"""

        resultado = auditar_ufw(saida)

        self.assertEqual(resultado["resultado"], "ATENCAO")

    def test_firewall_ativo_entrada_bloqueada(self):
        saida = """
Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)
"""

        resultado = auditar_ufw(saida)

        self.assertEqual(resultado["resultado"], "PASSOU")

    def test_firewall_inativo(self):
        saida = "Status: inactive"

        resultado = auditar_ufw(saida)

        self.assertEqual(resultado["resultado"], "ATENCAO")

    def test_saida_desconhecida(self):
        saida = "Erro ao consultar firewall"

        resultado = auditar_ufw(saida)

        self.assertEqual(resultado["resultado"], "NAO_AVALIADO")

    def test_politica_nao_identificada(self):
        saida = "Status: active"

        resultado = auditar_ufw(saida)

        self.assertEqual(resultado["resultado"], "NAO_AVALIADO")


if __name__ == "__main__":
    unittest.main()
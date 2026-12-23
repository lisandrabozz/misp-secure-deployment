import unittest
from unittest.mock import patch, mock_open

from audit.ufw import avaliar_ipv6_ufw
from main import auditar_ipv6_ufw


class TestIPv6UFW(unittest.TestCase):

    def test_casos(self):
        casos = [
            ("IPV6=yes\n", "PASSOU"),
            ("IPV6=no\n", "ATENCAO"),
            ('IPV6="yes"\n', "PASSOU"),
            ("# IPV6=yes comentado\nIPV6=no\n", "ATENCAO"),
            ("DEFAULT_INPUT_POLICY=\"DROP\"\n", "NAO_AVALIADO"),
        ]
        for conteudo, esperado in casos:
            with self.subTest(conteudo=conteudo):
                resultado = avaliar_ipv6_ufw(conteudo)
                self.assertEqual(resultado["controle"], "SEC-005")
                self.assertEqual(resultado["resultado"], esperado)

    @patch("builtins.open", mock_open(read_data="IPV6=no\n"))
    def test_le_o_arquivo_real(self):
        self.assertEqual(auditar_ipv6_ufw()[0]["resultado"], "ATENCAO")

    @patch("builtins.open", side_effect=FileNotFoundError())
    def test_arquivo_ausente(self, _):
        self.assertEqual(auditar_ipv6_ufw()[0]["resultado"], "NAO_AVALIADO")


if __name__ == "__main__":
    unittest.main()

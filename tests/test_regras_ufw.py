import unittest

from audit.ufw import extrair_regras

CABECALHO = (
    "Status: active\n"
    "Logging: on (low)\n"
    "Default: allow (incoming), allow (outgoing), disabled (routed)\n"
    "New profiles: skip\n"
    "\n"
    "To                         Action      From\n"
    "--                         ------      ----\n"
)


class TestExtrairRegras(unittest.TestCase):

    def test_regra_limit_como_na_vm(self):
        saida = CABECALHO + "2222/tcp                   LIMIT IN    Anywhere\n"

        dados = extrair_regras(saida)

        self.assertEqual(dados["regras"], [{
            "destino": "2222/tcp",
            "acao": "LIMIT",
            "direcao": "IN",
            "origem": "Anywhere",
            "ipv6": False,
        }])
        self.assertEqual(dados["nao_interpretadas"], [])

    def test_regra_ipv6(self):
        saida = CABECALHO + "2222/tcp (v6)              LIMIT IN    Anywhere (v6)\n"

        regra = extrair_regras(saida)["regras"][0]

        self.assertEqual(regra["destino"], "2222/tcp")
        self.assertEqual(regra["origem"], "Anywhere")
        self.assertTrue(regra["ipv6"])

    def test_formatos_variados(self):
        saida = CABECALHO + (
            "OpenSSH                    ALLOW IN    Anywhere\n"
            "80,443/tcp                 ALLOW IN    Anywhere\n"
            "Anywhere                   ALLOW IN    10.0.0.0/8\n"
            "2222/tcp on eth0           LIMIT IN    Anywhere\n"
        )

        regras = extrair_regras(saida)["regras"]

        destinos = [regra["destino"] for regra in regras]
        self.assertEqual(destinos, ["OpenSSH", "80,443/tcp", "Anywhere", "2222/tcp on eth0"])
        self.assertEqual(regras[2]["origem"], "10.0.0.0/8")

    def test_sem_regras(self):
        dados = extrair_regras("Status: inactive\n")

        self.assertEqual(dados["regras"], [])
        self.assertEqual(dados["nao_interpretadas"], [])

    def test_linha_estranha_nao_e_ignorada(self):
        saida = CABECALHO + "linha que nao segue o formato\n"

        dados = extrair_regras(saida)

        self.assertEqual(dados["regras"], [])
        self.assertEqual(dados["nao_interpretadas"], ["linha que nao segue o formato"])


if __name__ == "__main__":
    unittest.main()
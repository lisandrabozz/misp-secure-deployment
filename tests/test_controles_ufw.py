import unittest

from audit.ufw import avaliar_protecao_ssh, avaliar_entrada_aberta


def regra(destino, acao="ALLOW", origem="Anywhere", direcao="IN", ipv6=False):
    """Monta uma regra no mesmo formato que o extrair_regras devolve."""
    return {"destino": destino, "acao": acao, "direcao": direcao,
            "origem": origem, "ipv6": ipv6}


class TestProtecaoSSH(unittest.TestCase):

    def test_limit_na_porta_ssh_como_na_vm(self):
        resultado = avaliar_protecao_ssh([regra("2222/tcp", "LIMIT")])
        self.assertEqual(resultado["controle"], "SEC-003")
        self.assertEqual(resultado["resultado"], "PASSOU")

    def test_allow_de_qualquer_origem(self):
        resultado = avaliar_protecao_ssh([regra("2222/tcp", "ALLOW")])
        self.assertEqual(resultado["resultado"], "ATENCAO")

    def test_allow_de_origem_restrita(self):
        resultado = avaliar_protecao_ssh([regra("2222/tcp", "ALLOW", origem="10.0.0.0/8")])
        self.assertEqual(resultado["resultado"], "PASSOU")

    def test_sem_regra_para_a_porta(self):
        resultado = avaliar_protecao_ssh([regra("80/tcp", "ALLOW")])
        self.assertEqual(resultado["resultado"], "ATENCAO")

    def test_formatos_variados_da_porta(self):
        casos = [
            ("2222/tcp on eth0", "2222"),
            ("2222", "2222"),
            ("OpenSSH", "22"),
            ("22/tcp", "22"),
        ]
        for destino, porta in casos:
            with self.subTest(destino=destino):
                resultado = avaliar_protecao_ssh([regra(destino, "LIMIT")], porta_ssh=porta)
                self.assertEqual(resultado["resultado"], "PASSOU")

    def test_porta_udp_nao_conta_para_ssh(self):
        resultado = avaliar_protecao_ssh([regra("2222/udp", "LIMIT")])
        self.assertEqual(resultado["resultado"], "ATENCAO")


class TestEntradaAberta(unittest.TestCase):

    def test_somente_limit_como_na_vm(self):
        resultado = avaliar_entrada_aberta([regra("2222/tcp", "LIMIT")])
        self.assertEqual(resultado["controle"], "SEC-004")
        self.assertEqual(resultado["resultado"], "PASSOU")

    def test_allow_de_qualquer_origem_aparece_na_evidencia(self):
        regras = [regra("2222/tcp", "LIMIT"), regra("80,443/tcp", "ALLOW")]
        resultado = avaliar_entrada_aberta(regras)
        self.assertEqual(resultado["resultado"], "ATENCAO")
        self.assertIn("80,443/tcp", resultado["evidencia"])

    def test_allow_de_origem_restrita_nao_conta(self):
        resultado = avaliar_entrada_aberta([regra("3306/tcp", "ALLOW", origem="10.0.0.0/8")])
        self.assertEqual(resultado["resultado"], "PASSOU")

    def test_deny_nao_conta(self):
        resultado = avaliar_entrada_aberta([regra("23/tcp", "DENY")])
        self.assertEqual(resultado["resultado"], "PASSOU")
    def test_politica_allow_torna_atencao(self):
        resultado = avaliar_entrada_aberta([regra("2222/tcp", "LIMIT")], politica_entrada="allow")
        self.assertEqual(resultado["resultado"], "ATENCAO")
        self.assertIn("política padrão", resultado["motivo"].lower())

    def test_politica_deny_sem_regras_abertas_passa(self):
        resultado = avaliar_entrada_aberta([regra("2222/tcp", "LIMIT")], politica_entrada="deny")
        self.assertEqual(resultado["resultado"], "PASSOU")

if __name__ == "__main__":
    unittest.main()
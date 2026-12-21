import unittest

from audit.ssh import extrair_config_sshd

SAIDA_SSHD_FICTICIA = (
    "port 2222\n"
    "listenaddress [::]:2222\n"
    "listenaddress 0.0.0.0:2222\n"
    "permitrootlogin no\n"
    "maxauthtries 4\n"
    "allowusers admin suporte\n"
)


class TestExtrairConfigSSHD(unittest.TestCase):

    def test_opcao_simples(self):
        config = extrair_config_sshd(SAIDA_SSHD_FICTICIA)
        self.assertEqual(config["permitrootlogin"], ["no"])
        self.assertEqual(config["maxauthtries"], ["4"])

    def test_opcao_repetida_vira_lista(self):
        config = extrair_config_sshd(SAIDA_SSHD_FICTICIA)
        self.assertEqual(config["listenaddress"], ["[::]:2222", "0.0.0.0:2222"])

    def test_valor_com_espacos_fica_inteiro(self):
        config = extrair_config_sshd(SAIDA_SSHD_FICTICIA)
        self.assertEqual(config["allowusers"], ["admin suporte"])

    def test_nome_em_maiusculas_e_normalizado(self):
        config = extrair_config_sshd("PermitRootLogin no\n")
        self.assertEqual(config["permitrootlogin"], ["no"])

    def test_opcao_ausente_nao_existe(self):
        config = extrair_config_sshd(SAIDA_SSHD_FICTICIA)
        self.assertNotIn("passwordauthentication", config)

    def test_saida_vazia(self):
        self.assertEqual(extrair_config_sshd(""), {})


if __name__ == "__main__":
    unittest.main()
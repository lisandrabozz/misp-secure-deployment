import unittest

from audit.portas import extrair_portas, auditar_portas

SAIDA_SS_FICTICIA = (
    "Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
    'udp   UNCONN 0      0      127.0.0.53:53        0.0.0.0:*  users:(("systemd-resolve",pid=10,fd=14))\n'
    'udp   UNCONN 0      0      [::1]:323            *:*        users:(("chronyd",pid=11,fd=6))\n'
    'tcp   LISTEN 0      0      127.0.0.53:53        0.0.0.0:*  users:(("systemd-resolve",pid=10,fd=15))\n'
    'tcp   LISTEN 0      0      0.0.0.0:2222         0.0.0.0:*  users:(("sshd",pid=20,fd=3),("systemd",pid=1,fd=173))\n'
    'tcp   LISTEN 0      0      *:2222               *:*        users:(("sshd",pid=20,fd=4),("systemd",pid=1,fd=174))\n'
)


class TestExtrairPortas(unittest.TestCase):

    def test_ignora_cabecalho_e_conta_linhas(self):
        self.assertEqual(len(extrair_portas(SAIDA_SS_FICTICIA)), 5)

    def test_campos_de_uma_porta(self):
        porta = extrair_portas(SAIDA_SS_FICTICIA)[3]
        self.assertEqual(porta, {
            "protocolo": "tcp", "endereco": "0.0.0.0", "porta": "2222",
            "processo": "sshd", "local": False,
        })

    def test_enderecos_locais(self):
        portas = extrair_portas(SAIDA_SS_FICTICIA)
        self.assertTrue(portas[0]["local"])    # 127.0.0.53
        self.assertTrue(portas[1]["local"])    # [::1]
        self.assertFalse(portas[4]["local"])   # *

    def test_ipv6_com_porta(self):
        linha = 'tcp LISTEN 0 0 [::]:443 [::]:* users:(("apache2",pid=5,fd=4))\n'
        porta = extrair_portas(linha)[0]
        self.assertEqual(porta["endereco"], "[::]")
        self.assertEqual(porta["porta"], "443")

    def test_sem_processo(self):
        porta = extrair_portas("tcp LISTEN 0 0 0.0.0.0:80 0.0.0.0:*\n")[0]
        self.assertEqual(porta["processo"], "desconhecido")


class TestControlesPortas(unittest.TestCase):

    def test_cenario_da_vm(self):
        resultados = auditar_portas(SAIDA_SS_FICTICIA, permitidas=("2222",))
        self.assertEqual([r["controle"] for r in resultados], ["SEC-201", "SEC-202"])
        self.assertEqual([r["resultado"] for r in resultados], ["PASSOU", "ATENCAO"])
        self.assertIn("2222/tcp (sshd)", resultados[0]["evidencia"])

    def test_porta_inesperada(self):
        saida = SAIDA_SS_FICTICIA + 'tcp LISTEN 0 0 0.0.0.0:3306 0.0.0.0:* users:(("mariadbd",pid=7,fd=20))\n'
        resultado = auditar_portas(saida, permitidas=("2222",))[0]
        self.assertEqual(resultado["resultado"], "ATENCAO")
        self.assertIn("3306/tcp (mariadbd)", resultado["evidencia"])

    def test_porta_inesperada_mas_local_nao_conta(self):
        saida = SAIDA_SS_FICTICIA + 'tcp LISTEN 0 0 127.0.0.1:3306 0.0.0.0:* users:(("mariadbd",pid=7,fd=20))\n'
        resultado = auditar_portas(saida, permitidas=("2222",))[0]
        self.assertEqual(resultado["resultado"], "PASSOU")

    def test_somente_ipv4_passa_no_ipv6(self):
        saida = 'tcp LISTEN 0 0 0.0.0.0:2222 0.0.0.0:* users:(("sshd",pid=20,fd=3))\n'
        self.assertEqual(auditar_portas(saida, permitidas=("2222",))[1]["resultado"], "PASSOU")

    def test_saida_vazia(self):
        self.assertEqual(auditar_portas("")[0]["resultado"], "NAO_AVALIADO")


if __name__ == "__main__":
    unittest.main()

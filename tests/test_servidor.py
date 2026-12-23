import unittest
from unittest.mock import patch, MagicMock

from main import auditar_servidor

SAIDA_UFW = (
    "Status: active\n"
    "Default: allow (incoming), allow (outgoing), disabled (routed)\n"
    "\n"
    "To                         Action      From\n"
    "--                         ------      ----\n"
    "2222/tcp                   LIMIT IN    Anywhere\n"
)

SAIDA_SSHD = (
    "port 2222\n"
    "permitrootlogin no\n"
    "passwordauthentication no\n"
    "kbdinteractiveauthentication no\n"
    "permitemptypasswords no\n"
    "maxauthtries 4\n"
    "logingracetime 60\n"
    "x11forwarding no\n"
    "allowtcpforwarding no\n"
    "allowusers admin\n"
)

SAIDA_SS = (
    "Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
    'tcp   LISTEN 0      0      127.0.0.53:53        0.0.0.0:*  users:(("systemd-resolve",pid=10,fd=15))\n'
    'tcp   LISTEN 0      0      0.0.0.0:2222         0.0.0.0:*  users:(("sshd",pid=20,fd=3))\n'
    'tcp   LISTEN 0      0      *:2222               *:*        users:(("sshd",pid=20,fd=4))\n'
)

ORDEM = ["SEC-001", "SEC-002", "SEC-003", "SEC-004", "SEC-005",
         "SEC-101", "SEC-102", "SEC-103", "SEC-104", "SEC-105", "SEC-106", "SEC-107",
         "SEC-201", "SEC-202"]


def processo(stdout="", returncode=0, stderr=""):
    return MagicMock(returncode=returncode, stdout=stdout, stderr=stderr)


def falso_run(ufw=None, sshd=None, ss=None):
    """Cria um subprocess.run falso que responde conforme o comando pedido."""
    def run(argumentos, **kwargs):
        if "ufw" in argumentos:
            return ufw
        if "sshd" in argumentos:
            return sshd
        if "ss" in argumentos:
            return ss if ss is not None else processo(SAIDA_SS)
        raise AssertionError(f"Comando inesperado: {argumentos}")
    return run


class TestAuditoriaServidor(unittest.TestCase):

    def setUp(self):
        # Antes de CADA teste: simula a leitura do /etc/default/ufw da VM
        leitura = patch("main.ler_arquivo", return_value=("IPV6=no\n", None))
        leitura.start()
        self.addCleanup(leitura.stop)   # desfaz o mock ao fim de cada teste

    @patch("main.subprocess.run")
    def test_cenario_da_vm(self, mock_run):
        mock_run.side_effect = falso_run(ufw=processo(SAIDA_UFW), sshd=processo(SAIDA_SSHD))

        resultados = auditar_servidor()

        self.assertEqual([r["controle"] for r in resultados], ORDEM)
        self.assertEqual(
            [r["resultado"] for r in resultados],
            ["PASSOU", "ATENCAO", "PASSOU", "ATENCAO", "ATENCAO"] + ["PASSOU"] * 7 + ["PASSOU", "ATENCAO"],
        )

    @patch("main.subprocess.run")
    def test_porta_real_do_ssh_chega_ao_firewall(self, mock_run):
        # SSH na porta 2200, mas o LIMIT do UFW está na 2222 → SEC-003 deve dar ATENÇÃO
        mock_run.side_effect = falso_run(
            ufw=processo(SAIDA_UFW),
            sshd=processo(SAIDA_SSHD.replace("port 2222", "port 2200")),
        )

        resultados = auditar_servidor()

        self.assertEqual(resultados[2]["controle"], "SEC-003")  # posição 2 = 3º item
        self.assertEqual(resultados[2]["resultado"], "ATENCAO")

    @patch("main.subprocess.run")
    def test_sshd_sem_permissao(self, mock_run):
        mock_run.side_effect = falso_run(
            ufw=processo(SAIDA_UFW),
            sshd=processo(returncode=1, stderr="sudo: a password is required"),
        )

        resultados = auditar_servidor()

        self.assertEqual([r["controle"] for r in resultados], ORDEM)
        for resultado in resultados[5:12]:
            self.assertEqual(resultado["resultado"], "NAO_AVALIADO")
        self.assertIn("senha", resultados[5]["motivo"])

    @patch("main.subprocess.run")
    def test_tudo_sem_permissao_nao_quebra(self, mock_run):
        negado = processo(returncode=1, stderr="sudo: interactive authentication is required")
        mock_run.side_effect = falso_run(ufw=negado, sshd=negado, ss=negado)

        resultados = auditar_servidor()

        self.assertEqual(len(resultados), 14)
        coletados = [r for r in resultados if r["controle"] != "SEC-005"]  # SEC-005 não usa sudo
        self.assertTrue(all(r["resultado"] == "NAO_AVALIADO" for r in coletados))


if __name__ == "__main__":
    unittest.main()


import subprocess
import unittest
from unittest.mock import patch, MagicMock

from main import auditar_firewall

CONTROLES = ["SEC-001", "SEC-002", "SEC-003", "SEC-004"]


class TestAuditarFirewall(unittest.TestCase):

    @patch("main.subprocess.run")
    def test_sudo_exige_senha(self, mock_run):
        # Simula: sudo -n recusou porque precisaria de senha
        mock_run.return_value = MagicMock(
            returncode=1,
            stdout="",
            stderr="sudo: interactive authentication is required",
        )

        resultados = auditar_firewall()

        self.assertEqual([r["controle"] for r in resultados], CONTROLES)
        self.assertEqual(resultados[0]["resultado"], "NAO_AVALIADO")
        self.assertIn("senha", resultados[0]["motivo"])
        self.assertIn("interactive authentication is required", resultados[0]["evidencia"])
        for resultado in resultados[1:]:
            self.assertEqual(resultado["resultado"], "NAO_AVALIADO")

    @patch("main.subprocess.run")
    def test_ufw_ativo_com_permissao(self, mock_run):
        # Simula: sudo funcionou e o UFW respondeu
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout="Status: active\nDefault: allow (incoming), allow (outgoing), disabled (routed)\n",
            stderr="",
        )

        resultados = auditar_firewall()

        # Confere que o comando chamado foi exatamente o esperado (com -n!)
        argumentos = mock_run.call_args.args[0]
        self.assertEqual(argumentos, ["sudo", "-n", "ufw", "status", "verbose"])
        self.assertEqual([r["controle"] for r in resultados], CONTROLES)
        self.assertEqual(resultados[0]["resultado"], "PASSOU")
        self.assertEqual(resultados[1]["resultado"], "ATENCAO")

    @patch("main.subprocess.run")
    def test_comando_nao_encontrado(self, mock_run):
        # Simula: sudo não existe no sistema
        mock_run.side_effect = FileNotFoundError()

        resultados = auditar_firewall()

        self.assertEqual(len(resultados), 4)
        self.assertEqual(resultados[0]["resultado"], "NAO_AVALIADO")

    @patch("main.subprocess.run")
    def test_tempo_limite_excedido(self, mock_run):
        # Simula: o comando travou e passou de 10 segundos
        mock_run.side_effect = subprocess.TimeoutExpired(cmd="ufw", timeout=10)

        resultados = auditar_firewall()

        self.assertEqual(len(resultados), 4)
        self.assertEqual(resultados[0]["resultado"], "NAO_AVALIADO")


if __name__ == "__main__":
    unittest.main()

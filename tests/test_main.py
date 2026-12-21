import subprocess
import unittest
from unittest.mock import patch, MagicMock

from main import coletar_ufw


class TestColetaUFW(unittest.TestCase):

    @patch("main.subprocess.run")
    def test_sudo_exige_senha(self, mock_run):
        # Simula: sudo -n recusou porque precisaria de senha
        mock_run.return_value = MagicMock(
            returncode=1,
            stdout="",
            stderr="sudo: interactive authentication is required",
        )

        resultado = coletar_ufw()

        self.assertEqual(resultado["resultado"], "NAO_AVALIADO")
        self.assertIn("senha", resultado["motivo"])
        self.assertIn("interactive authentication is required", resultado["evidencia"])

    @patch("main.subprocess.run")
    def test_ufw_ativo_com_permissao(self, mock_run):
        # Simula: sudo funcionou e o UFW respondeu
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout="Status: active\nDefault: allow (incoming), allow (outgoing), disabled (routed)\n",
            stderr="",
        )

        resultado = coletar_ufw()

        # Confere que o comando chamado foi exatamente o esperado (com -n!)
        argumentos = mock_run.call_args.args[0]
        self.assertEqual(argumentos, ["sudo", "-n", "ufw", "status", "verbose"])
        self.assertEqual(resultado["resultado"], "ATENCAO")

    @patch("main.subprocess.run")
    def test_comando_nao_encontrado(self, mock_run):
        # Simula: sudo não existe no sistema
        mock_run.side_effect = FileNotFoundError()

        resultado = coletar_ufw()

        self.assertEqual(resultado["resultado"], "NAO_AVALIADO")

    @patch("main.subprocess.run")
    def test_tempo_limite_excedido(self, mock_run):
        # Simula: o comando travou e passou de 10 segundos
        mock_run.side_effect = subprocess.TimeoutExpired(cmd="ufw", timeout=10)

        resultado = coletar_ufw()

        self.assertEqual(resultado["resultado"], "NAO_AVALIADO")


if __name__ == "__main__":
    unittest.main()
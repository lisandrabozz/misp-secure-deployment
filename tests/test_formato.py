import subprocess
import unittest
from unittest.mock import patch, MagicMock

from audit.ufw import auditar_ufw
from main import auditar_firewall

# Todo resultado da auditoria deve ter exatamente estes campos
CAMPOS = {"controle", "resultado", "evidencia", "motivo"}


class TestFormatoResultado(unittest.TestCase):

    def test_auditar_ufw_sempre_tem_os_4_campos(self):
        saidas = [
            "Status: active\nDefault: allow (incoming), allow (outgoing)\n",
            "Status: active\nDefault: deny (incoming), allow (outgoing)\n",
            "Status: inactive\n",
            "texto qualquer",
            "Status: active\n",
        ]
        for saida in saidas:
            with self.subTest(saida=saida):
                resultado = auditar_ufw(saida)
                self.assertEqual(set(resultado.keys()), CAMPOS)

    @patch("main.subprocess.run")
    def test_coleta_com_excecao_tem_os_4_campos(self, mock_run):
        excecoes = [
            FileNotFoundError(),
            subprocess.TimeoutExpired(cmd="ufw", timeout=10),
        ]
        for excecao in excecoes:
            with self.subTest(excecao=type(excecao).__name__):
                mock_run.side_effect = excecao
                for resultado in auditar_firewall():
                    self.assertEqual(set(resultado.keys()), CAMPOS)

    @patch("main.subprocess.run")
    def test_coleta_com_sudo_negado_tem_os_4_campos(self, mock_run):
        mock_run.return_value = MagicMock(
            returncode=1,
            stdout="",
            stderr="sudo: interactive authentication is required",
        )
        for resultado in auditar_firewall():
            self.assertEqual(set(resultado.keys()), CAMPOS)


if __name__ == "__main__":
    unittest.main()

import json
import os
import stat
import tempfile
import unittest
from datetime import datetime

from audit.relatorio import gerar_relatorio, salvar_relatorio

RESULTADOS = [
    {"controle": "SEC-001", "resultado": "PASSOU", "evidencia": "", "motivo": ""},
    {"controle": "SEC-002", "resultado": "ATENCAO", "evidencia": "", "motivo": ""},
    {"controle": "SEC-003", "resultado": "ATENCAO", "evidencia": "", "motivo": ""},
]


class TestRelatorio(unittest.TestCase):

    def setUp(self):
        self.relatorio = gerar_relatorio(RESULTADOS, agora=datetime(2026, 12, 23, 16, 30),
                                         hostname="servidor-teste")

    def test_resumo_conta_cada_situacao(self):
        self.assertEqual(self.relatorio["resumo"],
                         {"PASSOU": 1, "ATENCAO": 2, "FALHOU": 0, "NAO_AVALIADO": 0})
        self.assertEqual(self.relatorio["total"], 3)

    def test_metadados(self):
        self.assertEqual(self.relatorio["hostname"], "servidor-teste")
        self.assertEqual(self.relatorio["data"], "2026-12-23T16:30:00")
        self.assertIn("Não constitui certificação", self.relatorio["aviso"])

    def test_arquivo_salvo_com_permissao_600(self):
        # TemporaryDirectory cria uma pasta temporária e apaga tudo ao final
        with tempfile.TemporaryDirectory() as temporaria:
            caminho = salvar_relatorio(self.relatorio, pasta=os.path.join(temporaria, "relatorios"))

            permissao = stat.S_IMODE(os.stat(caminho).st_mode)
            self.assertEqual(permissao, 0o600)

            with open(caminho, encoding="utf-8") as arquivo:
                self.assertEqual(json.load(arquivo)["total"], 3)


if __name__ == "__main__":
    unittest.main()

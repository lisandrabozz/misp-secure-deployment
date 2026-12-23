import unittest

from audit.armazenamento import (
    avaliar_espaco_var,
    avaliar_opcoes_montagem,
    avaliar_particoes_separadas,
    avaliar_uso_disco,
    extrair_df,
    extrair_findmnt,
)

SAIDA_DF_FICTICIA = (
    "Filesystem 1024-blocks Used Available Capacity Mounted on\n"
    "/dev/mapper/vg-root 36700160 3040870 31457280 9% /\n"
    "/dev/mapper/vg-var 10276044 434176 9332326 5% /var\n"
    "/dev/mapper/vg-home 5138022 100 4823449 1% /home\n"
)

LINHAS_FINDMNT_VM = [
    "/tmp tmpfs  rw,nosuid,nodev,noexec,inode64",
    "/var ext4   rw,nosuid,nodev,relatime",
    "/var/tmp ext4   rw,nosuid,nodev,noexec,relatime",
    "/var/log ext4   rw,nosuid,nodev,noexec,relatime",
    "/var/log/audit ext4   rw,nosuid,nodev,noexec,relatime",
    "/home ext4   rw,nosuid,nodev,relatime",
]


def montagens_vm():
    caminhos = ["/tmp", "/var", "/var/tmp", "/var/log", "/var/log/audit", "/home"]
    return {c: extrair_findmnt(l) for c, l in zip(caminhos, LINHAS_FINDMNT_VM)}


class TestArmazenamento(unittest.TestCase):

    def test_extrair_df(self):
        particoes = extrair_df(SAIDA_DF_FICTICIA)
        self.assertEqual(particoes["/var"]["uso"], 5)
        self.assertEqual(particoes["/var"]["livre_gb"], 8.9)

    def test_uso_disco(self):
        casos = [(9, "PASSOU"), (85, "ATENCAO"), (95, "FALHOU")]
        for uso, esperado in casos:
            with self.subTest(uso=uso):
                particoes = {"/": {"uso": uso, "livre_gb": 1.0}}
                self.assertEqual(avaliar_uso_disco(particoes)["resultado"], esperado)

    def test_espaco_var_da_vm_e_pouco(self):
        resultado = avaliar_espaco_var(extrair_df(SAIDA_DF_FICTICIA))
        self.assertEqual(resultado["resultado"], "ATENCAO")

    def test_var_sem_particao_usa_raiz(self):
        particoes = {"/": {"uso": 10, "livre_gb": 50.0}}
        self.assertEqual(avaliar_espaco_var(particoes)["resultado"], "PASSOU")

    def test_vm_passa_em_particoes_e_opcoes(self):
        self.assertEqual(avaliar_particoes_separadas(montagens_vm())["resultado"], "PASSOU")
        self.assertEqual(avaliar_opcoes_montagem(montagens_vm())["resultado"], "PASSOU")

    def test_tmp_sem_particao_propria(self):
        montagens = montagens_vm()
        montagens["/tmp"] = extrair_findmnt("/ ext4 rw,relatime")
        resultado = avaliar_particoes_separadas(montagens)
        self.assertEqual(resultado["resultado"], "ATENCAO")
        self.assertIn("/tmp", resultado["evidencia"])

    def test_falta_noexec(self):
        montagens = montagens_vm()
        montagens["/var/tmp"] = extrair_findmnt("/var/tmp ext4 rw,nosuid,nodev")
        resultado = avaliar_opcoes_montagem(montagens)
        self.assertEqual(resultado["resultado"], "ATENCAO")
        self.assertIn("/var/tmp sem noexec", resultado["evidencia"])


if __name__ == "__main__":
    unittest.main()

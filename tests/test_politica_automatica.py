import json

from escudo_mcp.cli import main


def _site(tmp_path, com_politica):
    (tmp_path / "index.html").write_text('<a href="https://wa.me/5561993580909">Fale comigo</a>', encoding="utf-8")
    if com_politica:
        (tmp_path / "escudo-politica.json").write_text(json.dumps({"contatos_publicos": ["+55 61 99358-0909"]}), encoding="utf-8")
    return tmp_path


def test_sem_politica_acusa_o_contato(tmp_path):
    assert main(["auditar", str(_site(tmp_path, False))]) != 0


def test_politica_na_pasta_vale_sem_flag(tmp_path):
    assert main(["auditar", str(_site(tmp_path, True))]) == 0

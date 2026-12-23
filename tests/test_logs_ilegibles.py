"""Un log que no se ha podido leer (entero o en parte) no puede acabar en «todo bien»."""

import gzip

import pytest

from logsentinel.__main__ import main

ATTACK = "".join(
    f"Dec 23 10:00:{i:02d} pc sshd[1]: Failed password for root from 203.0.113.9 port 22 ssh2\n" for i in range(20)
)
QUIET = "Dec 23 10:00:01 pc CRON[12]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)\n"


@pytest.fixture
def attack(tmp_path):
    path = tmp_path / "auth.log"
    path.write_text(ATTACK)
    return path


def test_uno_que_no_existe_no_deja_sin_mirar_los_demas(tmp_path, attack, capsys):
    assert main([str(tmp_path / "no-existe.log"), str(attack)]) == 2
    out, err = capsys.readouterr()
    assert "203.0.113.9" in out and "no-existe.log" in err


def test_si_no_se_entiende_nada_es_un_error(tmp_path, capsys):
    path = tmp_path / "otro.log"
    path.write_text("esto no es un log\nni esto\n")
    assert main([str(path)]) == 2
    out, err = capsys.readouterr()
    assert "Sin hallazgos" not in out and "ninguna de las 2 líneas" in err


def test_un_dia_tranquilo_no_es_un_error(tmp_path, capsys):
    path = tmp_path / "auth.log"
    path.write_text(QUIET)
    assert main([str(path)]) == 0
    out, err = capsys.readouterr()
    assert "Sin hallazgos" in out and err == ""


def test_un_log_vacio_no_es_un_error(tmp_path):
    path = tmp_path / "auth.log"
    path.write_text("")
    assert main([str(path)]) == 0


def test_un_gz_cortado_se_mira_hasta_donde_llega(tmp_path, capsys):
    path = tmp_path / "auth.log.1.gz"
    lines = "".join(f"Dec 23 09:{i // 60:02d}:{i % 60:02d} pc x[{i * 7919}]: {i * 104729}\n" for i in range(3000))
    data = gzip.compress((ATTACK + lines).encode())
    path.write_bytes(data[: len(data) // 2])
    assert main([str(path)]) == 2
    out, err = capsys.readouterr()
    assert "203.0.113.9" in out and "cortado" in err


def test_con_un_log_sin_leer_no_se_pisa_la_lista_de_bloqueo(tmp_path, attack, capsys):
    # Saldría incompleta, y quien la usa en el cortafuegos desbloquearía a los que faltan.
    blocklist = tmp_path / "bloqueadas.txt"
    blocklist.write_text("198.51.100.7\n")
    assert main([str(tmp_path / "no-existe.log"), str(attack), "--blocklist", str(blocklist)]) == 2
    assert blocklist.read_text() == "198.51.100.7\n"
    assert "bloqueadas.txt" in capsys.readouterr().err


def test_el_panel_dice_que_falta_un_log(tmp_path, attack):
    panel = tmp_path / "panel.html"
    main([str(attack), "--dashboard", str(panel)])
    assert "incompleto" not in panel.read_text()
    main([str(tmp_path / "no-existe.log"), str(attack), "--dashboard", str(panel)])
    assert "Panel incompleto: 1 log sin leer entero<" in panel.read_text()

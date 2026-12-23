"""El aviso de sudo dice desde dónde entró por SSH esa persona, y sube si es una IP nueva para ella."""

from logsentinel.detectors import Severity, analyze
from logsentinel.parser import parse_lines

ENTRA = "Dec 11 {h} srv sshd[10]: Accepted {m} for {u} from {ip} port 40112 ssh2"
SUDO = "Dec 11 {h} srv sudo[11]: {u} : user NOT in sudoers ; TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id"
MAL = (
    "Dec 11 {h} srv sudo[12]: pam_unix(sudo:auth): authentication failure; logname=marta uid=1004 euid=0 "
    "tty=/dev/pts/1 ruser=marta rhost=  user=marta"
)


def entra(h, ip, u="marta", m="password"):
    return ENTRA.format(h=h, ip=ip, u=u, m=m)


def hallazgo(lineas, regla="sudo_denied"):
    return next(f for f in analyze(list(parse_lines(lineas, year=2026))).findings if f.rule == regla)


def test_dice_desde_donde_entro():
    f = hallazgo([entra("09:14:02", "198.51.100.140"), SUDO.format(h="09:16:27", u="marta")])
    assert "198.51.100.140" in f.details and "09:14:02" in f.details and "password" in f.details
    assert f.severity is Severity.MEDIUM  # solo hay una entrada: no se sabe si es rara


def test_ip_nueva_para_esa_persona_sube_a_alta():
    f = hallazgo(
        [
            entra("08:31:14", "198.51.100.61"),
            entra("09:14:02", "198.51.100.140"),
            SUDO.format(h="09:16:27", u="marta"),
        ]
    )
    assert f.severity is Severity.HIGH
    assert "198.51.100.140" in f.details and "198.51.100.61" not in f.details and "nueva" in f.details


def test_la_ip_de_siempre_se_queda_en_media():
    f = hallazgo(
        [
            entra("08:00:00", "198.51.100.140"),
            entra("08:31:14", "198.51.100.61"),
            entra("09:14:02", "198.51.100.140"),
            SUDO.format(h="09:16:27", u="marta"),
        ]
    )
    assert f.severity is Severity.MEDIUM and "nueva" not in f.details


def test_no_cuentan_ni_otra_persona_ni_lo_que_paso_despues():
    f = hallazgo(
        [
            entra("09:00:00", "203.0.113.5", u="jordi"),
            SUDO.format(h="09:16:27", u="marta"),
            entra("09:30:00", "198.51.100.140"),
        ]
    )
    assert f.severity is Severity.MEDIUM
    assert "203.0.113.5" not in f.details and "198.51.100.140" not in f.details


def test_tambien_al_probar_contrasenas_de_sudo():
    lineas = [entra("08:31:14", "198.51.100.61"), entra("09:14:02", "198.51.100.140")]
    f = hallazgo(lineas + [MAL.format(h=f"09:16:0{i}") for i in range(4)], "privilege_guessing")
    assert f.severity is Severity.HIGH and "198.51.100.140" in f.details


def test_la_ip_deducida_no_va_a_la_lista_de_bloqueo():
    eventos = [entra("08:31:14", "198.51.100.61"), entra("09:14:02", "198.51.100.140")]
    a = analyze(list(parse_lines([*eventos, SUDO.format(h="09:16:27", u="marta")], year=2026)))
    assert "198.51.100.140" not in a.offending_ips()


def test_si_entro_otro_dia_lo_dice():
    f = hallazgo(
        [entra("09:14:02", "198.51.100.140").replace("Dec 11", "Dec 09"), SUDO.format(h="09:16:27", u="marta")]
    )
    assert "el 2026-12-09 a las 09:14:02" in f.details

"""Repaso del 23 de diciembre: el sudo nuevo de Ubuntu, inicios de sesión locales y reglas sin límite de tiempo."""

from datetime import datetime, timedelta

from logsentinel import Severity, analyze
from logsentinel.parser import EventKind, parse_lines

T0 = datetime(2026, 12, 1, 10, 0, 0)
DAY = 86400


def line(seconds: float, proc: str, msg: str) -> str:
    return f"{(T0 + timedelta(seconds=seconds)).isoformat()}+01:00 srv {proc}: {msg}"


def pam(seconds: float, proc: str, service: str, ruser: str = "ana", user: str = "ana", more: int = 0) -> str:
    what = f"{more} more authentication failures" if more else "authentication failure"
    return line(
        seconds,
        proc,
        f"pam_unix({service}:auth): {what}; logname=ana uid=1000 euid=0 tty= ruser={ruser} rhost=  user={user}",
    )


def findings(*lines: str):
    return analyze(list(parse_lines(lines))).findings


def rules(*lines: str) -> list[str]:
    return sorted(f.rule for f in findings(*lines))


# sudo-rs (Ubuntu 25.10 en adelante) no escribe "3 incorrect password attempts": solo queda la línea de PAM


def test_sudo_rs_failures_are_seen_through_pam():
    [found] = findings(pam(0, "sudo", "sudo"), pam(5, "sudo", "sudo", more=2))
    assert found.rule == "privilege_guessing" and found.user == "ana" and found.count == 3


def test_classic_sudo_is_not_counted_twice():
    # el sudo de siempre deja las dos cosas: las líneas de PAM y la suya
    lines = [
        pam(0, "sudo", "sudo"),
        line(6, "sudo", "ana : 2 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls"),
    ]
    assert rules(*lines) == []


def test_pkexec_failures_count_too():
    lines = [pam(i * 5, "polkit-agent-helper-1[9]", "polkit-1") for i in range(3)]
    assert rules(*lines) == ["privilege_guessing"]


def test_su_failure_belongs_to_whoever_ran_su():
    [event] = parse_lines([pam(0, "su", "su", ruser="eva", user="root")])
    assert event.kind is EventKind.SUDO_FAILED and event.user == "eva"


def test_three_sudo_typos_in_a_month_are_not_an_attack():
    assert rules(*[pam(i * 10 * DAY, "sudo", "sudo") for i in range(3)]) == []


# Inicio de sesión delante de la máquina


def test_guessing_at_the_login_screen():
    # gdm escribe su nombre con un corchete suelto: "gdm-password]:"
    [found] = findings(*[pam(i * 10, "gdm-password]", "gdm-password", ruser="") for i in range(5)])
    assert found.rule == "local_login_guessing" and found.user == "ana"


def test_login_screen_typos_on_different_days_are_normal():
    assert rules(*[pam(i * DAY, "gdm-password]", "gdm-password", ruser="") for i in range(8)]) == []


# Reglas que sumaban meses enteros


def test_spraying_needs_the_failures_to_be_close():
    def fails(gap):
        return [line(i * gap, "sshd[1]", f"Failed password for user{i} from 203.0.113.9 port 4 ssh2") for i in range(6)]

    assert rules(*fails(60)) == ["password_spraying"]
    assert rules(*fails(7 * DAY)) == []  # la IP de una oficina: cada semana se equivoca alguien


def test_enumeration_needs_the_names_to_be_close():
    def fails(gap):
        return [line(i * gap, "sshd[1]", f"Invalid user name{i} from 203.0.113.9 port 4") for i in range(6)]

    assert rules(*fails(60)) == ["user_enumeration"]
    assert rules(*fails(7 * DAY)) == []


# Cuentas de servicio


def test_service_account_from_a_package_is_low_priority():
    msg = "new user: name=mysql, UID=112, GID=118, home=/nonexistent, shell=/bin/false, from=none"
    [found] = findings(line(0, "useradd[7]", msg))
    assert found.severity is Severity.LOW


def test_low_uid_with_a_real_shell_is_still_worth_a_look():
    msg = "new user: name=mysqld, UID=112, GID=118, home=/root, shell=/bin/bash, from=none"
    [found] = findings(line(0, "useradd[7]", msg))
    assert found.severity is Severity.MEDIUM


def test_uid_zero_is_critical_whatever_the_shell():
    msg = "new user: name=toor, UID=0, GID=0, home=/root, shell=/usr/sbin/nologin, from=none"
    [found] = findings(line(0, "useradd[7]", msg))
    assert found.severity is Severity.CRITICAL


def test_openssh_10_process_name():
    [event] = parse_lines([line(0, "sshd-auth[3]", "Failed password for root from 203.0.113.9 port 4 ssh2")])
    assert event.kind is EventKind.FAILED

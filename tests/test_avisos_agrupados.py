"""Muchos avisos de golpe: Telegram corta a unos 20 mensajes por minuto."""

import io
import json
from datetime import datetime, timedelta

from logsentinel.__main__ import Mode, run_follow
from logsentinel.detectors import Config, Finding, Severity
from logsentinel.notifier import DiscordNotifier, NotifyError, Outbox, TelegramNotifier, WebhookNotifier, format_group

T0 = datetime(2026, 12, 23, 10, 0, 0)


def finding(i, severity=Severity.HIGH):
    ip = f"203.0.113.{i}"
    return Finding(severity, "r", f"Ataque desde {ip}", T0, T0 + timedelta(seconds=i), 1, ip=ip)


class Canal:
    name = "prueba"

    def __init__(self, fail=False):
        self.singles, self.groups, self.fail = [], [], fail

    def send(self, f, host=""):
        if self.fail:
            raise NotifyError("caído")
        self.singles.append(f)

    def send_group(self, fs, host=""):
        self.groups.append(list(fs))


class Reloj:
    now = 0.0

    def __call__(self):
        return self.now


def test_a_few_alerts_go_one_by_one():
    canal = Canal()
    Outbox(canal, clock=Reloj()).add([finding(i) for i in range(3)])
    assert len(canal.singles) == 3 and canal.groups == []


def test_many_alerts_at_once_go_in_one_message():
    canal = Canal()
    Outbox(canal, clock=Reloj()).add([finding(i) for i in range(30)])
    assert canal.singles == [] and [len(g) for g in canal.groups] == [30]


def test_a_slow_drip_is_held_and_nothing_is_lost():
    canal, reloj = Canal(), Reloj()
    box = Outbox(canal, clock=reloj)
    for i in range(25):  # uno por segundo
        reloj.now = float(i)
        box.add([finding(i)])
    assert len(canal.singles) == 10 and canal.groups == []
    reloj.now = 61.0
    box.flush()
    assert [len(g) for g in canal.groups] == [15]


def test_closing_sends_what_was_held():
    canal = Canal()
    box = Outbox(canal, clock=Reloj())
    for i in range(12):
        box.add([finding(i)])
    box.flush(force=True)
    assert len(canal.singles) == 12


def test_a_channel_without_groups_gets_every_alert():
    sent = []

    class Suelto:
        name = "suelto"

        def send(self, f, host=""):
            sent.append(f)

    Outbox(Suelto(), clock=Reloj()).add([finding(i) for i in range(30)])
    assert len(sent) == 30
    assert not hasattr(WebhookNotifier("https://x.example"), "send_group")


def test_a_failure_is_reported_and_does_not_raise():
    errors = []
    Outbox(Canal(fail=True), clock=Reloj(), on_error=lambda n, e: errors.append((n.name, str(e)))).add([finding(1)])
    assert errors == [("prueba", "caído")]


def test_group_message_puts_the_worst_first_and_fits_in_discord():
    fs = [finding(i, Severity.MEDIUM) for i in range(200)] + [finding(201, Severity.CRITICAL)]
    for f in fs:
        f.title = f.title + " x" * 400
    text = format_group(fs, "srv")
    assert "201 avisos" in text.splitlines()[0] and "srv" in text.splitlines()[0]
    assert "203.0.113.201" in text.splitlines()[1]
    assert "más" in text.splitlines()[-1]
    assert len(text) <= 2000


def test_group_message_strips_control_characters():
    f = finding(1)
    f.title = "malo\x1b[31m\nfalso"
    assert "\x1b" not in format_group([f] * 4)


def test_telegram_and_discord_send_the_group():
    sent = []

    class Respuesta(io.BytesIO):
        pass

    def opener(request, timeout):
        sent.append(json.loads(request.data))
        return Respuesta(b"{}")

    fs = [finding(i) for i in range(5)]
    TelegramNotifier("t", "7").send_group(fs, "srv", opener=opener)
    DiscordNotifier("https://discord.example/x").send_group(fs, "srv", opener=opener)
    assert sent[0]["chat_id"] == "7" and "5 avisos" in sent[0]["text"]
    assert "5 avisos" in sent[1]["content"]


def test_follow_groups_a_burst(tmp_path):
    log = tmp_path / "access.log"
    log.write_text(
        "".join(
            f'203.0.113.{i} - - [23/Dec/2026:10:00:00 +0100] "GET /?q=1+union+select+1 HTTP/1.1" 200 5 "-" "x"\n'
            for i in range(1, 9)
        )
    )
    canal, out, vueltas = Canal(), io.StringIO(), iter([False, False, True])
    run_follow(
        log,
        Mode(web=True),
        Config(),
        [canal],
        Severity.LOW,
        "srv",
        out,
        from_start=True,
        stop=lambda: next(vueltas),
        sleep=lambda _: None,
    )
    assert canal.singles == [] and len(canal.groups) == 1 and len(canal.groups[0]) >= 8
    assert out.getvalue().count("Inyección SQL") >= 8  # en pantalla salen todos

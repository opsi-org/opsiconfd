## Offene Punkte aus Abschnitt 6

**Was verbraucht die Event-Loop-CPU (~515 % von 800 %)?** Das ist unbelegt, ich habe auf Verdacht nichts geändert.

Vorgehen:
1. Auf dem Server `py-spy record --nonblocking -d 30 --native -p <worker-pid> -f flamegraph` für einen Worker, außerhalb der Spitzenzeiten und nach Freigabe, danach nach Threadname `opsiconfd` filtern.
2. Lokal ein Lastskript mit simulierten opsiclientd-Aufrufen und echter Redis/MySQL. Dazu `cProfile` pro Worker und `asyncio` im Debug-Modus (`slow_callback_duration`), um blockierende Aufrufe im Loop zu finden.
3. Verdachtsstellen getrennt messen: Websocket-/Messagebus-Verbindungen (~8.900), TLS, Session-Laden, Redis-Logging, `serialize_result`/`msgspec`.
4. Nach den Änderungen den Server erneut messen (Load, PSI, Latenz) und erst danach Worker-, Pool- und Redis-Parameter anpassen.

Ebenfalls offen: der MySQL-Pool mit 7 Verbindungen pro Worker und die Pool-Wartezeit, die „unclosed client session“-Fehler, und die übrigen `redis_lock`-Nutzer. Davon fallen nur `application/__init__.py` (`app-state`) und `driver.py` in den Request-Pfad, `backup.py` und `check/main.py` nicht.
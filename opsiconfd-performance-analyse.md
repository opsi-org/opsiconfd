# opsiconfd Performance-Analyse (Produktivserver `opsi`, 2026-12-10)

Zweck: Arbeitsgrundlage für einen lokalen Agent, der die Optimierungen im Repo `opsi-org/opsiconfd` umsetzt.
Alle Code-Referenzen beziehen sich auf den Tag **`4.3.62.5`** (auf dem Server installiert). Die Zeilennummern können im lokalen Branch abweichen, daher immer nach Funktionsnamen suchen.
`4.3.66.9` (aktuellster 4.3-Tag) hat dieselbe Slot-Logik, ein Update allein behebt das Problem also nicht.

Kennzeichnung der Aussagen: **[gemessen]** auf dem Server beobachtet, **[Code]** im Quellcode gelesen, **[Hypothese]** plausibel, aber nicht verifiziert.

---

## 1. Umgebung

| Punkt | Wert |
|---|---|
| Host | 8 vCPU, 31 GB RAM, kein Swap |
| opsiconfd | 4.3.62.5 (PyInstaller-Binary), `workers = 16`, `executor-workers` Default 16 |
| Redis | 8.0.4, Unix-Socket, 1 IO-Thread, `maxmemory` unbegrenzt, ~44.000 Keys, ~89 MB, ~6.500 Verbindungen (davon ~5.600 blockiert in XREAD) |
| MySQL | lokal per Unix-Socket, Pool 100 Verbindungen, geteilt auf Worker (siehe 4.5) |
| Clients | ~8.900 etablierte TCP-Verbindungen auf Port 4447, überwiegend opsiclientd 4.3.26 hinter wenigen NAT-IPs |
| Wichtige Config | `log-level-file = 6`, `audit-log-enabled = true`, `max-session-per-ip = 500`, `max-sessions-excludes` mit mehreren IPs |

---

## 2. Symptom und Messungen

### 2.1 Kernaussage
Der Flaschenhals ist **CPU und Warten auf begrenzte Ressourcen (Thread-Pool, globaler Redis-Lock)**, nicht IO.

- Load Average 15,8 / 14,0 / 13,6 auf 8 Kernen. **[gemessen]**
- `vmstat`: us 73–76 %, sy 18–20 %, id 4–9 %, **wa 0 %**, Run-Queue 10–21. **[gemessen]**
- PSI: cpu some avg300 ≈ 46 %, io some ≈ 0,1 %, memory ≈ 0 %. **[gemessen]**
- Keine Prozesse im D-State, IO-Durchsatz im Bereich weniger MB/s. **[gemessen]**
- ~62.000 Context-Switches/s, ~18.000 Interrupts/s, Softirq ~8 %. **[gemessen]**

### 2.2 Wo die CPU verbraucht wird (10-s-Sampling pro Thread, 100 % = 1 Kern)

| Thread-Gruppe | user % | sys % |
|---|---|---|
| Worker-Hauptthreads (Event-Loop, Threadname `opsiconfd`) | 431 | 84 |
| AnyIO-Worker-Threads (Thread-Pool, 252 Threads) | 76 | 28 |
| redis-server | 40 | 7 |
| RedisLogAdapter / RedisLogHandler | 19 | 7 |
| ManagerAsyncLoop | 9 | 0 |

**Wichtig und noch ungeklärt:** Rund 515 von 800 % CPU entfallen auf die **Event-Loops der Worker**, nur rund 105 % auf die Thread-Pool-Threads, in denen die Backend-Methoden laufen. Was die Event-Loops genau verbrauchen, ist **nicht per Profiling belegt**. Mögliche Anteile (alle **[Hypothese]**): HTTP/TLS-Verarbeitung, ~8.900 Websocket-Verbindungen des Messagebus, Session-Handling, Logging, Serialisierung. `py-spy` und `perf` sind auf dem Server nicht installiert. Siehe Abschnitt 6.

Alle 16 Worker sind gleichmäßig mit 28–48 % belegt (zusammen ~613 %). Es gibt keinen einzelnen heißen Worker.

### 2.3 RPC-Latenz (Client-Logs, letzte 10 Minuten, ~46.000 RPC-Requests, ~77/s)

Durchschnittliche Gesamtdauer eines RPC-Requests: **Ø 11,4 s**. Davon `method_execution` nur Ø ~1 s, `rpc_processing` Ø 7,6 s, `session_handling` Ø 1,9 s, `database` Ø 1 ms. **[gemessen]**
Das heißt: Die Requests **warten** (auf Thread-Pool-Slots und Locks), sie rechnen nicht. MySQL ist nicht der Engpass.

Top-Methoden nach aufsummierter Dauer:

| Methode | Aufrufe | Ø ms | Anteil Summe |
|---|---|---|---|
| `depot_acquireTransferSlot` | 10.531 | 12.581 | 36,9 % |
| `configState_getClientToDepotserver` | 12.407 | 6.736 | 23,3 % |
| `backend_getLicensingInfo` | 5.491 | 9.321 | 14,3 % |
| `productOnClient_updateObjects` | 3.128 | 7.322 | 6,4 % |
| `configState_getValues` | 2.479 | 5.873 | 4,1 % |
| `productOnDepot_getObjects` | 2.100 | 5.956 | 3,5 % |
| `product_getObjects` | 1.671 | 7.333 | 3,4 % |
| `host_getObjects` | 1.500 | 7.605 | 3,2 % |
| `log_write` | 925 | 4.806 | 1,2 % |

Maximum im Log ca. 185 s. Auch `/ssl/ca-certs.pem` (keine Backend-Methode) braucht Ø ~10 s. Das spricht für Thread-Pool- bzw. Event-Loop-Stau, nicht für langsame Methoden. **[gemessen]**

### 2.4 `depot_acquireTransferSlot` im Detail (7.758 Aufrufe in 10 Minuten)

| Messwert | Wert |
|---|---|
| Lock-Timeouts (`Failed to acquire 'transfer-slot-…' lock`) | **3.762 (~48 %)** |
| Dauer > 1 s | 87 % |
| Dauer > 5 s | 61 % |
| Dauer > 10 s | 43 % |
| Dauer > 30 s | 11 % |
| Median / p90 / p99 | 7,7 s / 33 s / 51 s |

**[gemessen]** Fast jeder zweite Aufruf endet im 10-s-Lock-Timeout und liefert dem Client `retry_after` (60–120 s). Das erzeugt Wiederholungen und damit zusätzliche Last (Rückkopplung).

### 2.5 Redis

- Befehlszeit pro Sekunde: `EVAL` ~328 ms/s (enthält die `SCAN`-Zeit, nicht doppelt zählen!), `SCAN` ~322 ms/s, alles andere < 20 ms/s. Redis ist damit zu **~35 %** ausgelastet (nicht 67 %, das war eine Doppelzählung in einer früheren Auswertung). **[gemessen]**
- Slowlog: ausschließlich das Slot-Zählscript `return #redis.call('SCAN', 0, 'MATCH', ARGV[1], 'COUNT', 1000000)[2]`, 15–40 ms pro Aufruf (Median ~18 ms). **[gemessen]**
- PING-Latenz über Unix-Socket Ø 2,4 ms, max 26 ms. **[gemessen]**
- Redis blockiert während jedes SCAN-Scripts komplett (single-threaded), alle anderen Befehle warten.

### 2.6 Weitere Beobachtungen

- Pro 5 Minuten ~2.200 neue Authentifizierungen bei ~28.000 RPCs, also ~7 Auth/s. Sessions werden also überwiegend wiederverwendet. **[gemessen]**
- Hauptlog: ~11.000 `Creating new file log` / `Closing inactive file log` in ~9 Stunden (~20/min). 16.500 Per-Client-Logdateien (381 MB). **[gemessen]**
- Mehrere Worker melden `Unhandled exception in worker … Unclosed client session` (aiohttp-Session nicht geschlossen), Dateien `/tmp/log_exception_<pid>.txt` auf dem Server. **Nicht analysiert.** **[gemessen, Ursache offen]**
- SAML/`xmlsec1` wird nur wenige Mal pro Stunde aufgerufen, irrelevant.

---

## 3. Ursachenanalyse

### 3.1 Hauptursache: blockierender globaler Redis-Lock in einer synchronen RPC-Methode **[Code + gemessen]**

Alle synchronen RPC-Methoden laufen über `run_in_threadpool` in einem AnyIO-Thread (`opsiconfd/application/jsonrpc.py`, `execute_rpc`: `if not iscoroutinefunction(method): return await run_in_threadpool(execute_sync_method, …)`).
Der Pool ist pro Worker auf `executor-workers` = **16** Threads begrenzt (`opsiconfd/worker.py`: `to_thread.current_default_thread_limiter().total_tokens = config.executor_workers`). Das passt zu den 252 beobachteten AnyIO-Threads bei 16 Workern.

`depot_acquireTransferSlot` (`opsiconfd/backend/rpc/depot.py`) macht:

1. `with redis_lock(f"transfer-slot-{slot_type}", acquire_timeout=10.0, lock_timeout=30.0)`. Der Lock ist **global pro Slot-Typ**, nicht pro Depot.
2. `redis_lock` (`opsiconfd/redis.py`) pollt mit `SET NX` und **`time.sleep(0.5)`**, bis zu 10 s. Der Thread ist die ganze Zeit blockiert.
3. **Innerhalb des Locks** läuft `self.get_max_transfer_slots(slot_type, [depot])`. Das ruft `host_getIdents` und `_configState_getValues` auf. Letzteres führt mehrere weitere `host_getIdents`, `config_getObjects` und `_configState_getObjects` aus, also grob 8–10 SQL-Abfragen, alles unter dem globalen Lock **[Code, Anzahl geschätzt]**.
4. **Innerhalb des Locks** läuft das SCAN-Lua-Script über den gesamten Keyspace (~44.000 Keys, ~18 ms, blockiert Redis).
5. Danach `SET` des Slot-Keys, Lock-Release per WATCH/MULTI-Transaktion.

Folgen:
- Der Durchsatz ist durch die **Lock-Haltezeit** begrenzt. Bei ~19 Anfragen/s und 0,5-s-Polling bildet sich eine Warteschlange.
- Jeder wartende Request belegt einen der 16 Threads seines Workers bis zu 10 s. Alle anderen Schritte, die ebenfalls `run_in_threadpool` brauchen, stauen sich dahinter (Request-Dekodierung, Serialisierung, Kompression, Session-Prüfungen, Blocked-Check, Auth). Das erklärt `session_handling` Ø 1,9 s und `/ssl/ca-certs.pem` Ø ~10 s (≈ Lock-Timeout) **[Hypothese, stark gestützt]**.
- Bei Timeout fragen die Clients später erneut, die Last verstärkt sich selbst.
- `depot_releaseTransferSlot` nimmt denselben Lock mit 30 s Wartezeit und blockiert ebenfalls Threads.

### 3.2 Nebenursache: Event-Loop-CPU **[Hypothese]**

Siehe 2.2. 515 % CPU in den Event-Loops sind nicht erklärt. Vor Optimierungen an dieser Stelle muss gemessen werden (Abschnitt 6).
Bekannte Verdachtsstellen im Code:
- `init_new_session` in `opsiconfd/session.py` ruft für jede neue Session `run_in_threadpool(_ip_address_in_networks_or_domains, …)` auf, weil `max-sessions-excludes` gesetzt ist. Die Funktion hat nur `timed_lru_cache(timeout=900, maxsize=128)`. Bei Tausenden unterschiedlicher Client-IPs ist der Cache praktisch wirkungslos.
- `check_blocked` führt pro Auth-Vorgang `GET` plus `TS.RANGE` gegen Redis aus.
- Logging über `RedisLogAdapter`/`RedisLogHandler`: 26 % eines Kerns, das sind ~3 % der Maschine, also gering.

### 3.3 Verstärker

- 16 Worker × ~16 Threads + Event-Loops auf 8 Kernen: viele Context-Switches (~62.000/s).
- MySQL-Pool: `_connection_pool_size = 100` wird auf `ceil(100 / workers)` = **7 Verbindungen pro Worker** verteilt, `max_overflow = 0`, `pool_timeout = 30` (`opsiconfd/backend/mysql/__init__.py`). Pro Worker können 16 Threads laufen, aber nur 7 gleichzeitig auf die DB zugreifen, weitere warten bis zu 30 s auf eine Verbindung. Server-Timing zeigt `database` Ø 1 ms, ob Pool-Wartezeit in `method_execution` steckt, ist **nicht gemessen** **[Hypothese]**.

---

## 4. Optimierungen pro Methode

Priorität: **P1** größter Effekt, **P2** deutlicher Effekt, **P3** gering oder optional.
Wichtig: Solange die Thread-Pools durch `depot_acquireTransferSlot` blockiert sind, bringen Mikro-Optimierungen an den anderen Methoden kaum messbare Latenzverbesserung. Reihenfolge der Umsetzung: erst 4.1, dann der Rest.

### 4.1 `depot_acquireTransferSlot` (und `depot_releaseTransferSlot`, `depot_listTransferSlot`)

Dateien: `opsiconfd/backend/rpc/depot.py` (Klasse `TransferSlot`, `get_max_transfer_slots`, die drei RPC-Methoden), `opsiconfd/redis.py` (`redis_lock`).
Weitere Nutzer der Slot-Keys, vor der Änderung prüfen und anpassen: `opsiconfd/application/admininterface.py`, `tests/backend/test_transfer_slots.py`, `tests/test_statistics.py` (per `grep -rn "TransferSlot\|redis_key(\"slot\")\|:slot:"`).

**A. (P1) Lock-frei und atomar zählen statt `SCAN` unter globalem Lock**

Slots pro Depot und Typ in einem **Sorted Set** halten (Member = `"<host_id>:<slot_id>"`, Score = Ablaufzeitpunkt in ms). Prüfen und Belegen in **einem Lua-Script**, kein Python-Lock mehr:

```lua
-- KEYS[1] = <redis_key('slot')>:<depot>:<slot_type>   (ZSET)
-- ARGV[1]=now_ms  ARGV[2]=ttl_ms  ARGV[3]=max_slots  ARGV[4]=member
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', ARGV[1])
if redis.call('ZSCORE', KEYS[1], ARGV[4]) then
  redis.call('ZADD', KEYS[1], tonumber(ARGV[1]) + tonumber(ARGV[2]), ARGV[4])  -- Slot erneuern
  return 1
end
if redis.call('ZCARD', KEYS[1]) < tonumber(ARGV[3]) then
  redis.call('ZADD', KEYS[1], tonumber(ARGV[1]) + tonumber(ARGV[2]), ARGV[4])
  redis.call('PEXPIRE', KEYS[1], 2 * tonumber(ARGV[2]))
  return 1
end
return 0
```

- Komplexität O(log n) statt O(Keyspace), Redis-Zeit pro Aufruf im Bereich < 0,1 ms statt ~18 ms.
- Das Script mit `register_script` bzw. `EVALSHA` registrieren.
- `depot_releaseTransferSlot`: `ZREM` statt `UNLINK` des Einzel-Keys, ohne Lock.
- `depot_listTransferSlot`: `ZRANGEBYSCORE now +inf` statt `scan_iter`.
- Verhalten beibehalten: Wiederverwendung eines vorhandenen `slot_id` erneuert die Laufzeit (`TRANSFER_SLOT_RETENTION_TIME` = 60 s), voller Slot-Satz liefert `TransferSlot(retry_after=randint(60, 120))`.
- Beim Wechsel des Datenmodells beachten: Beim Update laufen kurzzeitig noch alte Einzel-Keys (`…:slot:<depot>:<type>:<host>:<uuid>`) mit TTL 60 s. Ein Deployment ohne Übergang ist unkritisch (Slots verfallen nach 60 s).
- Alternative mit weniger Umbau: Slots weiter als Einzel-Keys speichern, zusätzlich pro Depot einen Zähler führen. Das ist fehleranfälliger (Zähler kann bei TTL-Ablauf driften), daher ZSET bevorzugen.

**B. (P1) Nichts Blockierendes mehr im Thread**

- Falls ein Lock beibehalten wird (nicht empfohlen): kein `time.sleep`-Polling im Request-Thread. Entweder Versuch ohne Warten und sofort `retry_after` zurückgeben, oder die Methode `async` machen (`iscoroutinefunction`-Zweig in `execute_rpc` läuft ohne Thread-Pool) und `async_redis_lock` aus `opsiconfd/redis.py` nutzen.
- Mit Variante A ist kein Lock mehr nötig. Der Request dauert dann Mikro- bis Millisekunden und gibt den Thread sofort frei.

**C. (P1) `get_max_transfer_slots` aus dem kritischen Pfad nehmen**

- Der Wert pro `(depot, slot_type)` ändert sich nur bei Konfigurationsänderung. Im Prozess cachen (TTL 30–60 s, z. B. `timed_lru_cache` wie in `session.py`) oder in Redis ablegen.
- Auf keinen Fall unter einem Lock berechnen.
- Alternativ die beiden SQL-Schritte (Depot-Existenz, Config-Wert) durch eine einzelne Abfrage ersetzen.

**D. (P2) Lock- und Timeout-Parameter**

- Falls der Lock bleibt: `acquire_timeout` von 10 s auf 1–2 s senken, `lock_timeout` von 30 s auf wenige Sekunden. Ein hängender Prozess hält den Lock sonst bis zu 30 s.
- Polling-Intervall 0,5 s ist zu grob bei kurzer Haltezeit (nach Freigabe verstreicht im Mittel 250 ms ungenutzt).

**E. (P3) Verhalten gegenüber Clients**

- `retry_after = randint(60, 120)` bleibt, wenn keine Slots frei sind. Nur sicherstellen, dass ein **Lock-Timeout** nicht dasselbe Signal liefert wie „Depot voll". Bei Lock-Timeout besser kurze Wartezeit (z. B. 5–15 s), nach Umstellung auf A entfällt der Fall ganz.

**Tests:** `tests/backend/test_transfer_slots.py` erweitern um: gleichzeitige Aufrufe aus N Threads (kein Überschreiten von `max_slots`), Erneuern per `slot_id`, Ablauf nach TTL, Release, List, Verhalten bei vollem Depot. Zusätzlich ein Lasttest-Skript (z. B. 500 gleichzeitige Acquire gegen echtes Redis) mit Messung der Median-/p99-Latenz vorher und nachher.

**Erwarteter Effekt:** Entfernt die Haupt-Rückstau-Ursache (~48 % Lock-Timeouts, 37 % der gesamten Wartezeit), gibt Threads frei, senkt die Redis-Blockierung um ~320 ms/s.

### 4.2 `configState_getClientToDepotserver`

Datei: `opsiconfd/backend/rpc/obj_config_state.py` (Funktion beginnt bei „def configState_getClientToDepotserver", `_configState_getValues` direkt darüber).
Aufrufer: opsiclientd (`Config.py`, `OpsiService.py`, `EventProcessing.py`, `CacheService.py`) praktisch immer mit **einem** Client (`clientIds=<eigene Host-ID>`), teils mit `masterOnly=not dynamicDepot` und `productIds`. Serverseitig zusätzlich `_get_responsible_depot_id` in `opsiconfd/backend/rpc/main.py`.

**Ist-Zustand [Code]:** Für **einen** Client entstehen ca. 10 SQL-Abfragen, jeweils über die RPC-Wrapper (ACL-Prüfung, Typkonvertierung):
- `host_getIdents(type="OpsiConfigserver")`
- `host_getIdents(type="OpsiDepotserver", id=…)` (alle Depots)
- `host_getIdents(type="OpsiClient", id=…)`
- `configState_getValues` → `_configState_getValues(with_defaults=True)` mit `host_getIdents` (Depots), `config_getObjects`, `host_getIdents(id=…)`, `_configState_getObjects` (mehrmals), `host_getIdents(type="OpsiClient")`

Weitere Schwächen:
- `clientIds.remove(client_id)` in der Schleife ist O(n²) bei vielen Clients (Admin-Oberfläche, `RPCProductDependencyMixin` übergibt Listen).
- Bei `masterOnly=False` wird `productOnDepot_getObjects(productId=productIds)` aufgerufen. Bei leerem `productIds` werden **alle** ProductOnDepot-Objekte aller Depots geladen. Danach verschachtelte Schleifen (`for used_depot_id … for i, element in enumerate(result)`), also O(Depots × Clients).

**Optimierungen:**
1. **(P1)** Fast-Path für den Normalfall `len(clientIds) ≤ ~10` und `masterOnly=True`: eine einzige SQL-Abfrage, die Client-Existenz (HOST, `type = 'OpsiClient'`), den Wert von `clientconfig.depot.id` aus CONFIG_STATE und die Depot-Typprüfung (HOST, `type = 'OpsiDepotserver'`) zusammenführt. Fehlt der Wert, gilt der Configserver (bisheriges Verhalten, inklusive Prüfung `config_server_id in depotIds`). Ergebnisformat `{"depotId", "clientId", "alternativeDepotIds": []}` unverändert lassen.
2. **(P1)** Interne Aufrufe an die RPC-Wrapper vermeiden und direkt auf `self._mysql` bzw. die internen `_…_getObjects` gehen (ACL-/Konvertierungs-Overhead entfällt, `check_acl=False` ist hier ohnehin gesetzt).
3. **(P2)** Selten ändernde Daten cachen: Configserver-ID (`get_configserver_id()` existiert schon in `_configState_getValues`, wiederverwenden), Liste der Depot-IDs. TTL 30–60 s oder Invalidierung über die vorhandenen Events bei `host_*`-Schreibzugriffen. Per-Worker-Cache bedeutet bis zu 16 verschiedene Stände, bei kurzer TTL unkritisch.
4. **(P2)** `_configState_getValues(with_defaults=True)` selbst vereinfachen. Sie wird auch von `configState_getValues` (2.479 Aufrufe/10 min) und `get_max_transfer_slots` benutzt, die Optimierung wirkt dort mit. Doppelte `host_getIdents`-Aufrufe zusammenfassen, `defaults` und Depot-Config nur laden, wenn gebraucht.
5. **(P2)** `clientIds` als `set` bzw. `dict` führen statt `list.remove`. Ergebnisse nach `depotId` gruppieren statt in verschachtelten Schleifen zu suchen.
6. **(P2)** Bei `masterOnly=False`: `productOnDepot_getObjects` nur für die tatsächlich benötigten Depots und Produkte abfragen. Den Hash `"|productId;productVersion;packageVersion"` pro Depot cachen und bei `productOnDepot_*`-Änderungen invalidieren, oder in SQL per `GROUP_CONCAT` berechnen.
7. **(P3)** Client-seitig (opsiclientd, anderes Repo): Das Ergebnis innerhalb eines Event-Laufs wiederverwenden. Pro Event wird die Methode an mehreren Stellen mit identischen Parametern aufgerufen (12.407 Aufrufe in 10 min, ~20/s).

**Tests:** vorhandene `tests/backend/rpc/test_obj_config_state.py` erweitern: Ergebnisgleichheit Alt/Neu für Clients mit und ohne Depot-Konfiguration, unbekannter Client, unbekanntes Depot, `masterOnly=False` mit und ohne `productIds`, Alternativ-Depots.

### 4.3 `backend_getLicensingInfo`

Datei: `opsiconfd/backend/rpc/general.py` (`backend_getLicensingInfo`, `_get_licensing_info`, `_get_client_info`). Pool-Logik: Paket `python-opsi`, Datei `opsi/opsi/licensing/_licensing.py` (`OpsiLicensePool`, `get_default_opsi_license_pool`).
Aufrufer opsiclientd: `backend_getLicensingInfo(licenses=False, legacy_modules=False, dates=False)` und damit `allow_cache=True`. Es gibt also genau einen Cache-Schlüssel, nach dem ersten Aufruf ist alles ein Cache-Treffer.

**Ist-Zustand [Code]:**
- `_get_licensing_info` hat `@lru_cache(maxsize=10)` mit `ttl_hash` (1 Stunde). Der Cache gilt **pro Worker-Prozess** (16 Mal separat).
- Jeder Request ruft `pool.modified()` auf: `os.path.exists`, `isdir`, `glob`, `getmtime` je Lizenzdatei. Das passiert bei jedem Aufruf im Thread.
- Bei Cache-Miss: bis zu 4 `config_getObjects`-Aufrufe und `pool.client_numbers` führt `_get_client_info` aus, also eine **Aggregat-SQL über HOST × PRODUCT_ON_CLIENT** für alle ~9.000 Clients. `client_numbers` wird dabei **mehrfach** ausgewertet: einmal direkt, einmal in `get_modules()`, bei `dates=True` zusätzlich pro Datum.
- **Kein Stampede-Schutz:** Mehrere gleichzeitige Threads rechnen bei kaltem Cache alle dasselbe.
- Die TTL-Grenze `round(time.time() / 3600)` ist für alle 16 Worker identisch. Zur vollen Stunde laufen bis zu 16 Aggregat-SQLs gleichzeitig.
- Die ~9 s Ø-Dauer entstehen laut Server-Timing überwiegend durch Warten im Thread-Pool. Der eigentliche Cache-Treffer ist billig. **[Hypothese, stark gestützt durch 4.1-Analyse]**

**Optimierungen:**
1. **(P1)** Wirkt automatisch mit 4.1: Thread-Pool-Stau weg.
2. **(P1)** **Schneller Pfad ohne Thread-Pool:** Methode `async` machen. Wenn der Cache gültig und `allow_cache` gesetzt ist, sofort zurückgeben, nur bei Neuaufbau `run_in_threadpool`. Vorher prüfen, ob `@rpc_method` und die Interface-Erzeugung `async def`-Methoden unterstützen (`execute_rpc` unterstützt sie, es gibt vermutlich schon Beispiele im Repo: `grep -rn "async def" opsiconfd/backend/rpc`).
3. **(P2)** `pool.modified()` zeitlich drosseln, z. B. höchstens alle 5–10 s per `time.monotonic()` prüfen statt bei jedem Request.
4. **(P2)** `client_numbers` **einmal** pro Neuberechnung bestimmen und an `get_modules()` weitergeben (`OpsiLicensePool.client_numbers` ist Property ohne Cache). Das ist eine Änderung in `python-opsi`.
5. **(P2)** Ergebnis prozessübergreifend teilen: Cache in Redis (z. B. 5–10 min TTL) oder Single-Flight (nur ein Prozess/Thread rechnet, andere warten oder liefern den alten Wert). Neuberechnung mit zufälligem Jitter auf die TTL, damit nicht alle Worker gleichzeitig ablaufen.
6. **(P3)** `_get_client_info` als schlankere Abfrage: Indizes auf `PRODUCT_ON_CLIENT (productId, installationStatus, clientId)` prüfen, `EXPLAIN` ausführen. Nur relevant bei häufigem Cache-Miss.
7. **(P3)** Antwort verkleinern: opsiclientd nutzt nur `available_modules` (siehe `CacheService.init_from_service`). Ein leichtgewichtiger Endpunkt oder ein Parameter für die minimale Antwort spart Serialisierung (`serialization` Ø 1,8 s im Server-Timing, großteils Wartezeit).
8. **(P3)** Client-seitig (opsiclientd): Lizenzinfo nur bei Bedarf (WAN/VPN) abfragen. 5.491 Aufrufe/10 min (~9/s) legen nahe, dass die Abfrage bei jedem Service-Connect passiert.

**Tests:** `tests/backend/rpc/test_general.py` (enthält bereits Lizenz-Tests): Cache-Treffer, Invalidierung bei geänderter Lizenzdatei, `allow_cache=False`, parallele Aufrufe (nur eine Neuberechnung).

### 4.4 `productOnClient_updateObjects`

Datei: `opsiconfd/backend/rpc/obj_product_on_client.py`. Hilfsfunktionen: `opsiconfd/backend/mysql/__init__.py` (`insert_object`, `insert_query`, `get_columns`), `opsiconfd/backend/rpc/main.py` (`_send_messagebus_event`), `opsiconfd/messagebus/redis.py` (`sync_send_message`), `opsiconfd/backend/rpc/opsipxeconfd.py`.

**Ist-Zustand [Code]:** Pro Aufruf mit N ProductOnClients:
1. `_get_ace` und Konvertierung aller Objekte (`to_object_class_list`).
2. **N einzelne** `INSERT … ON DUPLICATE KEY UPDATE`-Statements (`insert_object` → `insert_query` baut pro Objekt Spaltenliste, ACL-Prüfung und Konvertierungen neu auf) in **einer** Session mit einem Commit.
3. Danach pro Objekt **ein synchroner Redis-`XADD`** (`_send_messagebus_event("productOnClient_updated", …)`).
4. `opsipxeconfd_product_on_clients_updated`: konvertiert die Objekte erneut, tut aber nur etwas für `NetbootProduct`.
5. **Audit-Log:** Ist `audit-log-enabled` an und wird `actionRequest` mitgeschickt, ruft `_productOnClient_audit_action_request_set` zusätzlich `auditLog_bulkInsertObjects` auf (weiterer DB-Schreibvorgang). `_productOnClient_action_request_supplied` prüft nur `actionRequest is not None`, d. h. auch `actionRequest="none"` zählt als „gesetzt". Gerade opsiclientd sendet beim Statusupdate häufig `none` **[Hypothese, im Live-Betrieb prüfen]**.

**Optimierungen:**
1. **(P1)** Wirkt automatisch mit 4.1 (Thread-Pool-Stau).
2. **(P2)** **Audit-Noise reduzieren:** Kein Audit-Eintrag, wenn `actionRequest` `none` ist oder sich nicht ändert, und insbesondere nicht, wenn der Aufruf vom Client selbst stammt (`session.host_id == productOnClient.clientId`) und nur Status/Ergebnis aktualisiert. Das spart Schreibvorgänge und Serialisierung. **Fachlich mit uib klären:** Welche Audit-Ereignisse sind gewollt?
3. **(P2)** **Messagebus-Events bündeln:** alle Events einer Anfrage in **einer** Redis-Pipeline senden (neue Funktion `sync_send_messages(list)` neben `sync_send_message`) statt N Roundtrips.
4. **(P2)** Messagebus-Event nur senden, wenn jemand zuhört (z. B. gecachte Prüfung, ob auf `event:productOnClient_updated` Reader existieren, TTL wenige Sekunden). Nicht ohne Abstimmung ändern: die Streams puffern bis `MAX_STREAM_LENGTH`, spätere Leser erwarten evtl. Historie.
5. **(P2)** **SQL bündeln:** Objekte nach Attributmenge gruppieren und pro Gruppe ein Multi-Row-`INSERT … ON DUPLICATE KEY UPDATE` bzw. `executemany` ausführen. Bei `set_null=False` unterscheiden sich die Spaltenmengen je Objekt, daher gruppieren. Zusätzlich `get_columns`, `getIdent` und die Konvertierungsfunktionen pro Aufruf einmal statt je Objekt ermitteln.
6. **(P3)** `opsipxeconfd_product_on_clients_updated`: früh abbrechen, wenn kein `NetbootProduct` enthalten ist, ohne erneute Objektkonvertierung.
7. **(P3)** DB-Konfiguration prüfen (nicht im Code): `innodb_flush_log_at_trx_commit`, `innodb_buffer_pool_size`, Indizes auf `PRODUCT_ON_CLIENT`. Server-Timing zeigt `database` Ø 1 ms, hier ist wahrscheinlich nichts zu holen.

**Tests:** `tests/backend/rpc/test_obj_product_on_client.py`: Ergebnisgleichheit (gleiche DB-Inhalte nach Update), Teil-Updates mit unterschiedlichen Attributen im selben Batch, Events (Anzahl und Inhalt), Audit-Verhalten.

### 4.5 Querschnitt (alle Methoden)

| Prio | Maßnahme | Ort |
|---|---|---|
| P1 | **Keine blockierenden Wartezeiten in synchronen RPC-Methoden.** Alle Aufrufer von `redis_lock` im Request-Pfad prüfen (`grep -rn "redis_lock" opsiconfd/`). Treffer u. a. in `backend/rpc/depot.py`, `backend/rpc/driver.py`, `application/__init__.py`, `backup.py`, `check/main.py` | `opsiconfd/redis.py`, genannte Dateien |
| P1 | **Thread-Pool-Hops pro Request reduzieren.** Rein CPU-leichte Prüfungen (IP-in-Netz) direkt im Event-Loop statt per `run_in_threadpool`. Netzwerk-Einträge einmal parsen, DNS-Auflösung getrennt cachen (nur Domainnamen brauchen `getaddrinfo`). Der bisherige `timed_lru_cache(maxsize=128)` ist bei Tausenden Client-IPs wirkungslos | `opsiconfd/session.py` (`_ip_address_in_networks_or_domains`, `init_new_session`, `check_network`) |
| P2 | **Sync/Async-Mischung**: Methoden, die nur Redis (async) brauchen, als `async def` implementieren. Dann entfallen die Thread-Pool-Hops komplett | `execute_rpc` zeigt, dass beides unterstützt wird |
| P2 | **MySQL-Pool**: 100 Verbindungen / 16 Worker = 7 pro Worker, bei 16 Threads pro Worker. Pool-Wartezeit messen (SQLAlchemy `pool.status()` / Log-Events). Danach Pool größer oder `workers` und `executor-workers` aufeinander abstimmen. `max_connections` der MySQL-Instanz beachten | `opsiconfd/backend/mysql/__init__.py` (`_connection_pool_size`, `_connection_pool_timeout`) |
| P2 | **Worker-Anzahl**: 16 Worker auf 8 Kernen. Testweise 8–10 Worker, dabei `executor-workers` und Pool anpassen. Im Wartungsfenster und mit Messung | `/etc/opsi/opsiconfd.conf` (`workers`, `executor-workers`) |
| P2 | **Redis-IO-Threads**: Redis 8.0.4 läuft mit `io-threads 1` bei ~6.500 Clients und ~10.000 Ops/s. `io-threads 2–4` kann das Netzwerk-Handling entlasten. Vorab prüfen, ob die Änderung zur Laufzeit oder nur per Neustart möglich ist | Redis-Konfiguration |
| P2 | **Messagebus-Websockets**: 5.577 blockierte `XREAD`-Clients. Prüfen, wie viele Websocket-Verbindungen pro Client bestehen, welche Ping-/Reconnect-Intervalle gelten und ob Verbindungen unnötig lange offen bleiben | `opsiconfd/messagebus/` |
| P3 | **Logging**: `log-level-file = 6` (alle Per-Client-Logs). Bei dieser Last Level senken oder Per-Client-Logging begrenzen. Der Dateiwechsel (~20/min) ist gering, Gesamtanteil ~3 % der Maschine | `/etc/opsi/opsiconfd.conf` |
| P3 | **Fehlerklasse „Unclosed client session"** (aiohttp) analysieren und beheben | `/tmp/log_exception_*.txt` auf dem Server als Ausgangspunkt |
| P3 | **Client-Verhalten**: Intervalle der opsiclientd-Events entzerren (Jitter), damit nicht ~9.000 Clients gleichzeitig synchronisieren. Das Rückkopplungsrisiko aus 3.1 sinkt dadurch deutlich | opsiclientd-Konfiguration, andere Codebasis |

---

## 5. Empfohlene Reihenfolge der Umsetzung

1. **4.1 A+B+C** (lock-freie Slot-Zählung, kein blockierendes Warten, `get_max_transfer_slots` gecacht). Größter Effekt, klar abgegrenzt, gut testbar.
2. **4.5 Thread-Pool-Hops** in `session.py` reduzieren.
3. **4.3** Schneller Pfad für `backend_getLicensingInfo`.
4. **4.2** Fast-Path für `configState_getClientToDepotserver` und Vereinfachung von `_configState_getValues`.
5. **4.4** Bündelung bei `productOnClient_updateObjects`.
6. Danach **erneut messen** (Abschnitt 6) und erst dann Worker-/Pool-/Redis-Parameter anpassen.

---

## 6. Offene Punkte und Messplan

### 6.1 Nicht geklärt
- **Was verbraucht die Event-Loop-CPU (~515 % von 800 %)?** Das ist der größte unerklärte Anteil. Ohne Profiling ist unklar, wie viel CPU nach Behebung des Lock-Staus tatsächlich frei wird. Die Optimierungen oben reduzieren primär **Latenz und Rückstau**, die CPU-Auslastung sinkt vermutlich durch weniger Wiederholungen (Retries) und weniger Context-Switches, aber das ist eine **Hypothese**.
- Ob MySQL-Pool-Wartezeit in `method_execution` steckt.
- Wie viele Websocket-/Messagebus-Verbindungen pro Client existieren und was sie kosten.
- Warum so viele Clients gleichzeitig `depot_acquireTransferSlot` aufrufen (~19/s). Mögliche Ursache sind koordinierte Events oder Wiederholungen nach Lock-Timeout.

### 6.2 Profiling (lokal oder, mit Vorsicht, auf Produktion)
- Lokal: Lasttest mit simulierten opsiclientd-Aufrufen (acquireTransferSlot, getClientToDepotserver, getLicensingInfo, updateObjects, authentifizierte Sessions) gegen eine lokale Instanz mit echtem Redis und MySQL. Profiling mit `py-spy record --native` bzw. `cProfile` pro Worker.
- Auf Produktion nur minimal-invasiv: `py-spy record --nonblocking -d 30 -p <worker-pid>` (kein Anhalten des Prozesses), einzelner Worker, außerhalb der Spitzenzeiten, vorher Freigabe einholen.

### 6.3 Baseline und Erfolgskriterien (vorher/nachher vergleichen)

| Messgröße | Vorher | Ziel |
|---|---|---|
| Load Average | ~14–16 | < 8 |
| `/proc/pressure/cpu` some avg300 | ~46 % | deutlich < 20 % |
| `depot_acquireTransferSlot` Median / p99 | 7,7 s / 51 s | < 50 ms / < 500 ms |
| Lock-Timeouts pro 10 min | ~3.760 | 0 |
| RPC Ø Gesamtdauer | 11,4 s | < 500 ms |
| Redis Befehlszeit (`EVAL`/`SCAN`) | ~650 ms/s | < 20 ms/s |
| `/ssl/ca-certs.pem` Dauer | Ø 10 s | < 50 ms |

### 6.4 Reproduzierbare, read-only Messbefehle (auf dem Server)

```bash
# CPU/IO/Memory-Druck
cat /proc/pressure/cpu /proc/pressure/io /proc/pressure/memory; vmstat 1 6

# Redis: Befehlszeit pro Sekunde (Differenz zweier INFO commandstats-Messungen im Abstand von 10 s)
# Passwort aus redis-internal-url in /etc/opsi/opsiconfd.conf; per REDISCLI_AUTH übergeben, nie ausgeben
redis-cli -s /run/redis/redis-server.sock info commandstats
redis-cli -s /run/redis/redis-server.sock slowlog get 20

# RPC-Auswertung aus den Client-Logs (niedrige Priorität!)
#   nice -n19 ionice -c3 python3 …  über /var/log/opsi/opsiconfd/*.log, Zeilen
#   "JSONRPC request completed: method=…, duration=…ms" und "Server-Timing …"
#   sowie "Failed to acquire 'transfer-slot…' lock"
```

---

## 7. Hinweise für den umsetzenden Agent

- Basis-Branch klären: Für Produktion ist `4.3` relevant (`4.3.66.9` ist der aktuellste Tag, `4.4.0.x` existiert ebenfalls). Alle Änderungen zuerst gegen den Stand aus Produktion (4.3) entwerfen.
- Vor jeder Änderung: bestehende Tests der betroffenen Module ausführen und das Verhalten mit Tests festschreiben (Ergebnisgleichheit Alt/Neu).
- Keine Änderung der RPC-Schnittstellen (Methodennamen, Parameter, Rückgabeformat), da ältere opsiclientd-Versionen (z. B. 4.3.26) sie nutzen.
- Rückwärtskompatibilität beim Slot-Datenmodell beachten (siehe 4.1 A). `admininterface.py` und `tests/test_statistics.py` greifen ebenfalls auf Slot-Keys zu.
- Der Produktivserver darf nur lesend und mit niedriger Priorität vermessen werden. Änderungen an `/etc/opsi/opsiconfd.conf` oder Neustarts nur nach Rücksprache.
- Die Konfigurationsdatei `/etc/opsi/opsiconfd.conf` enthält Klartext-Passwörter (Redis, Grafana). Keine Werte daraus in Berichte, Commits oder Logs übernehmen.

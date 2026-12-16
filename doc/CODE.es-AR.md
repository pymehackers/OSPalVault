# Referencia técnica del código de OSPal Vault

Este CODE también está disponible en:\
[en-GB](CODE.en-GB.md), [en-US](CODE.md), es-AR, [es-ES](CODE.es-ES.md)

Referencia técnica quirúrgica para desarrolladores y modelos de lenguaje de inteligencia artificial. Usá el índice y los encabezados con ancla estable para saltar directamente a la sección necesaria sin leer todo el repositorio.

## Índice

1. [Arquitectura y decisiones de diseño](#1-arquitectura-y-decisiones-de-diseño)
2. [Mapa de módulos](#2-mapa-de-módulos)
3. [Índice de símbolos clave](#3-índice-de-símbolos-clave)
4. [Flujos principales](#4-flujos-principales)
5. [Mapa de entradas y rutas](#5-mapa-de-entradas-y-rutas)
6. [Análisis de impacto](#6-análisis-de-impacto)
7. [Puntos de extensión](#7-puntos-de-extensión)

---

## 1. Arquitectura y decisiones de diseño

OSPal Vault es una aplicación web HTTPS en Python 3.13+ respaldada por PostgreSQL y precedida por un HAProxy local. Utiliza namespace packages implícitos (cero archivos `__init__.py`), indentación estricta de dos espacios y prefijos de tipo en minúscula (`v`, `c`, `a`, `l`, `d`, `ld`, `s`, `f`, `m`, `p`).

Decisiones invariantes de diseño:

- **Topología de red Caso 2 (`80`/`443` HAProxy → `11080`/`11443` loopback)**: El servicio Python escucha únicamente en `127.0.0.1:11080` (retos ACME HTTP-01 y redirección permanente `308` a HTTPS) y `127.0.0.1:11443` (TLS 1.2+ con lectura de PROXY protocol v1/v2 y recarga en caliente de certificados). El HAProxy local publica `*:80` y `*:443` sin terminar TLS, propagando la IP real del cliente mediante `send-proxy`.
- **Aislamiento en PostgreSQL y fechas UTC nativas**: El servicio corre bajo el usuario de sistema `ospalvault` (`/opt/ospalvault/`) y se conecta como rol `ospalvault` a la base de datos `ospalvault`, cuyo tablespace dedicado vive en `/opt/ospalvault/db/`. Toda fecha persistida utiliza el dominio `date_native` de PostgreSQL (`YYYY-MM-DD@HH-MM-SS.mmm` en UTC) y toda visualización humana se formatea como `YYYY/MM/DD@HH:MM:SS.mmm`.
- **Ingesta de OSPal (`append-only`)**: Las sesiones se identifican por `(activation_id, session_id)` (`session_uid = <activation_id>__<session_id>`), evitando colisiones entre computadoras corporativas que arranquen en el mismo milisegundo. Cada evento dentro de una sesión lleva un contador forense creciente `seq` (`UNIQUE(session_pk, seq)` con `ON CONFLICT DO NOTHING`). Nada de lo que envíe un cliente puede sobrescribir ni borrar eventos previos: un `/undo` del empleado llega como un nuevo `audit_event` (`action: "turn_undone"`), anotando `undone_by_seq` y `undone_at` en los eventos anteriores para resaltarlos visualmente sin alterar su `payload_json` ni su `search_text`.
- **Doble representación del token de ingesta y doble cifrado anti-MITM**: `ingest_tokens` guarda `token_hash` (SHA-256 verificado en tiempo constante con `hmac.compare_digest`) junto con `token_enc` (`enc:v1:...` AES-256-GCM bajo `OSPALVAULT_MASTER_KEY`). Además de HTTPS TLS 1.2/1.3 con cifrados AEAD de secreto perfecto hacia delante (y fijación estricta SHA-256 o validación CA+SAN sin TOFU en los clientes OSPal), `POST /api/ingest/batch` procesa sobres bidireccionales `ospalvault-aes256gcm-v1` (`fProcessEncryptedIngestBatch`): OSPal identifica la clave mediante un `kid` opaco `HMAC-SHA256`, deriva claves efímeras de petición y respuesta con `HKDF-SHA256` y cifra los lotes comprimidos con `AES-256-GCM`, de modo que ni el texto de las sesiones ni el token viajan jamás en claro, ni siquiera tras proxies con terminación TLS.
- **Despliegue desde GitHub sin caché y sin `sudo`**: Los instaladores de Debian y Alpine corren directamente como `root`, consultan la API de commits de GitHub (`Cache-Control: no-cache`) para resolver el SHA exacto (evitando los 5 minutos de caché de `raw.githubusercontent.com`), no utilizan `EOF`/heredocs ni `awk`, y generan `/root/webapp-install.log` (`0600`) y `/root/webapp-credentials.txt` (`0600`).

**Datos del visor en 1.1.0.** La versión 2 del esquema añade campos derivados mediante fInitDB. El campo original last_event_at sigue determinando la retención. La API obtiene last_event_at de last_activity_at, la fecha del último evento, y muestra por separado last_received_at, la fecha de recepción. Un proceso en segundo plano bloquea una sesión antigua por transacción, lee bloques de 64 registros, reconstruye búsquedas, resultados, contadores y marcas de deshacer ausentes y asigna viewer_version 2. Si el servicio se reinicia, continúa con las sesiones pendientes. Los contenidos originales se conservan.

**Eliminación administrativa en 1.2.0.** El esquema 3 añade `deleted_session_ranges` para evitar que los reintentos recuperen datos borrados manualmente. Guarda la huella SHA-256 del UID de sesión y los límites de cada intervalo consecutivo de secuencias eliminadas. La ingesta confirma los reenvíos sin recrear esos eventos. Sigue aceptando secuencias nuevas y las que faltaban en los intervalos. El empleado carece de permisos para borrar o editar el historial. Solo un administrador de Vault puede solicitar el borrado de sesiones completas desde el panel o la API autenticada. La retención automática sigue siendo independiente.

---

## 2. Mapa de módulos

| Módulo | Ruta | Responsabilidad | Depende de | Usado por |
|---|---|---|---|---|
| Base de datos y criptografía | `backend/db.py` | Fechas UTC nativas, cifrado AES-256-GCM, PBKDF2 acotado por semáforo, pool PostgreSQL e inicialización `fInitDB` con cerrojo consultivo | `psycopg2`, `cryptography` | `backend/ingest.py`, `backend/viewer.py`, `backend/openapi.py`, `backend/server.py` |
| Ingesta forense | `backend/ingest.py` | Validación Bearer en tiempo constante, indexado de texto sin tildes, persistencia `append-only` por lotes y marcas de `/undo` | `backend/db.py`, `backend/viewer.py` | `backend/server.py` |
| Línea temporal y exportación | `backend/viewer.py` | Reconstrucción tipada de la línea temporal (`fBuildSessionTimeline`) y exportadores `.jsonl` y `.md` | `backend/db.py` | `backend/ingest.py`, `backend/server.py` |
| OpenAPI y Swagger | `backend/openapi.py` | Especificación canónica OpenAPI 3.0.3 (`en-US`) e interfaz Swagger autocontenida compatible con CSP | `backend/db.py` | `backend/server.py` |
| Operaciones con sesiones | `backend/sessions.py` | Filtros compartidos, vista previa, eliminación transaccional y totales de máquinas | db.py, psycopg2 | server.py |
| Servidor HTTP/HTTPS | `backend/server.py` | Punto de entrada, liberación de puertos, PROXY v1/v2, recarga TLS, guardián de conexiones, rate-limit, sesiones web, API REST y SPA | `backend/db.py`, `backend/ingest.py`, `backend/viewer.py`, `backend/openapi.py`, `backend/sessions.py` | `ospalvault.service`, `ospalvault.openrc` |
| Núcleo de navegador | `frontend/assets/common.js` | Carga i18n (`en-GB`, `en-US`, `es-AR`, `es-ES`), banderas SVG, barra superior, cliente API con CSRF, modales accesibles y avisos | `frontend/locales/*.json`, `frontend/assets/img/icons.svg` | `frontend/assets/views.js`, `frontend/assets/app.js` |
| Paneles | `frontend/assets/views.js` | Accesos del resumen, computadoras, ingesta, usuarios, ajustes y cuenta | common.js, sessions.js | app.js |
| Selección administrativa | `frontend/assets/session-delete.js` | Selección entre páginas, grupos filtrados, vista previa y confirmación | common.js, sessions.css | sessions.js, session-viewer.js |
| Explorador | `frontend/assets/sessions.js` | Resultados adaptables, filtros combinables e historial de navegación | common.js, session-viewer.js, session-delete.js | views.js |
| Visor | `frontend/assets/session-viewer.js` | Turnos con barras de TUI Advanced, eventos originales, actualización incremental y coincidencias | common.js, session-format.js, session-delete.js, app.css, sessions.css | sessions.js |
| Tipografía monoespaciada | `frontend/assets/app.css` | Fuente y tamaño comunes para el código, los razonamientos, el Markdown y los datos técnicos | Variables CSS | Paneles, `sessions.css`, `api-doc.css` |
| Formato de auditoría | `frontend/assets/session-format.js` | Código Markdown visible, mensaje renderizado desplegable, cambios, estado y resaltado | common.js, sessions.css | session-viewer.js |
| Shell SPA y enrutador | `frontend/assets/app.js` | Enrutado `/auth/*`, `/admin/dashboard/<pestaña>/` y `/user/dashboard/<pestaña>/`, barra lateral de 270 px y accesibilidad móvil (`inert`, foco, `Escape`) | `frontend/assets/common.js`, `frontend/assets/views.js` | `frontend/index.html` |
| Instalador Debian | `deploy/install-update-reinstall-debian.sh` | `--install`, `--update`, `--reinstall` y `--uninstall` idempotentes en Debian (systemd y respaldo en contenedores) | `deploy/haproxy.cfg`, `deploy/ospalvault.service` | Operador `root` / `curl \| bash` |
| Instalador Alpine | `deploy/install-update-reinstall-alpine.sh` | `--install`, `--update`, `--reinstall` y `--uninstall` idempotentes en Alpine Linux (OpenRC y respaldo en contenedores) | `deploy/haproxy.cfg`, `deploy/ospalvault.openrc` | Operador `root` / `curl \| bash` |

---

## 3. Índice de símbolos clave

| Símbolo | Archivo:Línea | Qué hace |
|---|---|---|
| `fFormatDateNative` | `backend/db.py:52` | Formatea marcas UTC como `YYYY-MM-DD@HH-MM-SS.mmm` para BD, logs y exportaciones |
| `fFormatDateDisplay` | `backend/db.py:108` | Convierte fechas nativas almacenadas a `YYYY/MM/DD@HH:MM:SS.mmm` para visualización |
| `fEncryptSecret` / `fDecryptSecret` | `backend/db.py:185` | Cifrado/descifrado AES-256-GCM `enc:v1:` ligado a contexto bajo `OSPALVAULT_MASTER_KEY` |
| `fHashPassword` / `fVerifyPassword` | `backend/db.py:234` | Hashing y verificación PBKDF2-HMAC-SHA256 (`600000` iteraciones) dentro de semáforo |
| `PoolConnectionsDB` | `backend/db.py:326` | Pool PostgreSQL acotado y seguro entre hilos con comprobación de inactividad y `rollback` al devolver |
| `fInitDB` | `backend/db.py:485` | Convergencia transaccional del esquema con `pg_advisory_xact_lock`, dominio `date_native`, admin inicial y token de ingesta · Esquema 2 del visor y esquema 3 de eliminación |
| `fProcessEncryptedIngestBatch` | `backend/ingest.py:115` | Valida ventana anti-repetición, resuelve `kid` `HMAC`, descifra lotes `ospalvault-aes256gcm-v1` (`HKDF-SHA256` + `AES-256-GCM`) y sella la respuesta |
| `fAuthenticateIngestToken` | `backend/ingest.py:273` | Verifica en tiempo constante el Bearer token contra los hashes SHA-256 activos y actualiza su uso |
| `fExtractEventSearchText` | `backend/ingest.py:342` | Extrae texto plegado sin tildes de mensajes, razonamientos, herramientas, scripts, salidas y eventos forenses |
| `fIngestBatch` | `backend/ingest.py:461` | Persistencia transaccional `append-only` de máquinas, sesiones, eventos y marcas no destructivas de `/undo`. Omite los reenvíos de secuencias borradas por un administrador. |
| `fExtractCallsFromReply` | `backend/viewer.py:122` | Lee reply.items y los formatos de llamada anteriores. |
| `fClassifyEvent` | `backend/viewer.py:198` | Clasifica registros y resultados para la indexación y la vista. |
| `fBuildSessionView` | `backend/viewer.py:273` | Asocia propuestas, inicios, resultados y mensajes mostrados, y conserva una fila por evento. |
| `fReindexNextSession` | `backend/ingest.py:397` | Reconstruye los campos derivados de una sesión histórica por transacción. |
| `fLoadSingleSessionWithEvents` | `backend/server.py:1062` | Carga una instantánea coherente o la parte que se reemplaza desde un inicio de turno. |
| `fQuerySessionEvidence` | `backend/server.py:878` | Lee un registro almacenado o localiza palabras por secuencia y metadatos de sesión. |
| `fQueryComputers` | `backend/server.py:1142` | Devuelve el inventario en la propiedad `computers` para ambos paneles. |
| `fRenderComputers` | `frontend/assets/views.js:143` | Carga el inventario y permite abrir las sesiones de una activación. |
| `ldTabs` | `frontend/assets/app.js:14` | Orden del menú compartido por administradores y auditores. Empieza por Resumen, Computadoras (`nav.computers`) y Sesiones. |
| `fRenderSessions` | `frontend/assets/sessions.js:97` | Prepara los filtros, aplica los cambios de desplegable y recupera la página y la sesión al volver. |
| `fOnFilterChange` | `frontend/assets/sessions.js:157` | El evento `change` de un `select` llama a `requestSubmit()`. El formulario reinicia el desplazamiento a cero y `fSearch` descarta las respuestas anteriores. |
| `fRenderSingleSessionViewer` | `frontend/assets/session-viewer.js:17` | Alterna turnos y eventos, sigue la actividad y recorre las coincidencias. |
| `--mono-size` | `frontend/assets/app.css:9` | La regla compartida de la línea 1154 usa Ubuntu Mono con alternativas del sistema, interlineado de 1.55 y un tamaño de 1.45rem. Hasta 640px, la variable pasa a 1.2rem. |
| `fEntryBody` | `frontend/assets/session-format.js:128` | Muestra el texto literal en `.audit-markdown-source` y deja `fMarkdown` en un desplegable cerrado con la clave `audit.renderedMessage`. |
| `fEntryNode` / `--tl-bar` | `frontend/assets/session-viewer.js:269` / `frontend/assets/app.css:933` | El tipo, la herramienta, el subtipo y la acción determinan la barra según `dColorsBarDefault` y `Theme.mColor` de TUI Advanced con `green-terminal`. El borde de búsqueda y `/undo` respetan esa barra. |
| `fTurn` | `frontend/assets/session-viewer.js:388` | Obtiene la vista previa del turno plegado de los primeros 100 caracteres del Markdown del empleado. |
| `fBuildSessionTimeline` | `backend/viewer.py:469` | Reconstruye los eventos tipados del visor forense emparejando inicios/resultados de herramientas y resaltando `/undo` |
| `fExportSessionJSONL` / `fExportSessionMarkdown` | `backend/viewer.py:492` / `backend/viewer.py:522` | Genera descargas forenses en JSONL íntegro o informe Markdown |
| `fBuildOpenAPISpec` / `fRenderSwaggerHTML` | `backend/openapi.py:8` | Construye `openapi.json` (OpenAPI 3.0.3) y sirve el explorador Swagger autenticado en `/api/doc/` |
| `fReleaseOpenPortIfOwned` | `backend/server.py:282` | Cierra cualquier proceso propio anterior que mantenga abiertos los puertos `11080` o `11443` antes del `bind` |
| `fGetCertificateFingerprint` | `backend/server.py:355` | Calcula la huella hexadecimal SHA-256 de 64 caracteres del certificado TLS activo |
| `fConsumeProxyProtocol` | `backend/server.py:383` | Lee cabeceras PROXY protocol v1 y v2 únicamente desde proxies de confianza |
| `ServerHTTPSProxy` | `backend/server.py:517` | Servidor HTTPS multihilo en `11443` con guardián de conexiones, PROXY protocol y recarga TLS en caliente |
| `fCreateWebSession` / `fValidateWebSession` | `backend/server.py:623` | Crea y valida cookies `HttpOnly`, tokens CSRF, caducidad deslizante y vida máxima |
| `fBuildOverviewData` | `backend/server.py:912` | Calcula métricas de flota, modos, señales forenses, tamaño PostgreSQL y disco |
| `fSessionConditions` | `backend/sessions.py:33` | Genera los mismos predicados SQL para el listado y el grupo filtrado completo. |
| `fSessionDeletion` | `backend/sessions.py:190` | Firma o comprueba la selección revisada y registra el borrado en admin_audit. |
| `fRemoveSessionRows` | `backend/sessions.py:146` | Bloquea máquinas y sesiones, elimina primero los eventos y actualiza contadores. |
| `fCreateSelection` | `frontend/assets/session-delete.js:126` | Conserva los UID marcados entre páginas de una misma búsqueda. |
| `fCreateController` | `frontend/assets/session-delete.js:8` | Muestra el alcance, pide confirmación explícita y actualiza la vista. |
| `fQuerySessions` | `backend/server.py:1016` | Combina términos sin tildes, fechas UTC de inicio, modo, máquina, usuario, IP, marcas y filtros de evento. |
| `OSPalVaultHTTPHandler` | `backend/server.py:1196` | Cabeceras CSP/HSTS, reto ACME HTTP-01, redirección `308` a HTTPS, enrutado SPA, CSRF y despacho `/api/*` |
| `fMain` | `backend/server.py:2719` | Inicializa PostgreSQL, abre `11080` y `11443`, lanza mantenimiento periódico y gestiona parada limpia |
| `fResolveSourceTree` | `deploy/install-update-reinstall-debian.sh:267` | Usa árbol local o resuelve el SHA sin caché en GitHub y descarga el tarball exacto |
| `fSetupDatabasePostgres` | `deploy/install-update-reinstall-debian.sh:365` | Converge rol `ospalvault`, tablespace `/opt/ospalvault/db` y base de datos aislada `ospalvault` |

---

## 4. Flujos principales

1. **Ingesta forense por lotes (`Binario OSPal Corp → OSPal Vault`)**:
   - `HAProxy (:443, tcp send-proxy)` → `ServerHTTPSProxy.process_request_thread` (`backend/server.py:543`) → `fConsumeProxyProtocol` (`backend/server.py:383`) → handshake TLS 1.2+ PFS (`mGetCurrentSSLContext`) → `OSPalVaultHTTPHandler.do_POST` → `mHandleIngestBatch` (`backend/server.py:1900`) → `fProcessEncryptedIngestBatch` (`backend/ingest.py:115`) → `fIngestBatch` (`backend/ingest.py:461`) → actualiza `machines` y `ospal_sessions`, inserta en `ospal_session_events` (`ON CONFLICT DO NOTHING`) y marca `turn_undone` sin borrar filas → responde `200` con sobre `ospalvault-aes256gcm-v1` cifrado y autenticado mutuamente.
2. **Búsqueda en texto completo y reproducción forense**:
   - Navegador `sessions.js:fRenderSessions` → `GET /api/user/sessions?q=...` → `OSPalVaultHTTPHandler.mHandleGetAPI` → `mRequireSessionAPI` (`fValidateWebSession`) → `fQuerySessions` (`backend/server.py:1016`) → devuelve sesiones coincidentes.
   - Abrir `?uid=<session_uid>&view=turns` o `&view=events&seq=<n>` → `GET /api/user/sessions/<session_uid>?compact=1` → `fLoadSingleSessionWithEvents` → `fBuildSessionView` → `fCompactTimeline` → `session-viewer.js`. Ambas vistas comparten referencias mediante `sources`. Los filtros y el texto libre quedan en el estado del historial del navegador.
   - La actualización automática envía `X-Background: 1`, `after_seq` y `revision`. Si nada cambia se devuelve `replace_from=null`. En otro caso el cliente sustituye las entradas desde la secuencia indicada, con cero para una recarga completa. La revisión de inserción detecta eventos tardíos. Un deshacer puede adelantar el límite. Las claves estables mantienen los paneles sin cambios. Si un UID borrado reaparece, el servidor comprueba que la revisión anterior pertenece a esa sesión antes de enviar cambios parciales. El visor descarta los eventos obsoletos al sustituir la sesión completa.
   - `raw_seq` recupera el registro almacenado, `entry` una ficha completa y `match` las coincidencias de cada término. El JSONL lee los eventos completos almacenados y el Markdown usa la cronología reconstruida.
3. **Autenticación y retorno al endpoint solicitado**:
   - Petición sin sesión a `GET /admin/dashboard/sessions/` → `OSPalVaultHTTPHandler.do_GET` (`backend/server.py:1524`) → `302 /auth/login/?next=%2Fadmin%2Fdashboard%2Fsessions%2F` → `POST /api/auth/login` → `mHandleAuthLogin` (`backend/server.py:1931`) → `fVerifyPassword` → `fCreateWebSession` → retorno directo a `/admin/dashboard/sessions/`.
4. **Eliminación administrativa de sesiones**
   - `fCreateController` → `POST /api/admin/sessions/deletion-preview` → `fSessionDeletion`. El alcance es `selected` con `session_uids` no vacío, `filtered` con los filtros aplicados sin paginación o `all` explícito. La vista previa devuelve cantidades y una muestra. Su firma HMAC vincula administrador, sesión web, alcance, cantidad de eventos, claves primarias ordenadas y revisiones. Caduca a los cinco minutos o al reiniciar el servicio.
   - `DELETE /api/admin/sessions` exige el mismo objetivo, `count` y `confirmation`. Ambas peticiones requieren cookie de administrador y cabecera CSRF. Si cambia la selección, se devuelve 409. En una transacción de lectura repetible se bloquean las máquinas antes que las sesiones, se anotan los intervalos eliminados, se borran los eventos antes que sus sesiones, se recalculan los contadores de las máquinas y se añade un resumen `delete_sessions` a `admin_audit`. Un conflicto revierte la transacción. Ajustes muestra la cuenta, fecha UTC, IP, alcance y cantidades de los borrados recientes.

5. **Inventario de computadoras**
   - `/admin/dashboard/computers/` o `/user/dashboard/computers/` → `app.js:fRoute` → `views.js:fRenderComputers` → `GET /api/user/computers` → `fQueryComputers`. El filtro de Sesiones consume la misma lista `computers`. Las rutas de inventario se registran sin alias. Una pestaña desconocida devuelve 404.

---

## 5. Mapa de entradas y rutas

| Ruta / Comando | Handler | Archivo |
|---|---|---|
| `GET /.well-known/acme-challenge/<token>` | `OSPalVaultHTTPHandler.mServeACMEChallenge` | `backend/server.py:1367` |
| `GET /` | `OSPalVaultHTTPHandler.do_GET` (redirección por rol) | `backend/server.py:1495` |
| `GET /auth/{login,register,recover}/` | `OSPalVaultHTTPHandler.do_GET` + `app.js:fRoute` | `backend/server.py:1484`, `frontend/assets/app.js:504` |
| `GET /admin/dashboard/{overview,computers,sessions,ingestion,users,settings,account}/` | `OSPalVaultHTTPHandler.do_GET` + `views.js` | `backend/server.py:1512`, `frontend/assets/views.js` |
| `GET /user/dashboard/{overview,computers,sessions,account}/` | `OSPalVaultHTTPHandler.do_GET` + `views.js` | `backend/server.py:1512`, `frontend/assets/views.js` |
| `GET /api/doc/` y `GET /api/doc/openapi.json` | `mHandleGetAPI` → `fRenderSwaggerHTML` / `fBuildOpenAPISpec` | `backend/server.py:1622`, `backend/openapi.py:8` |
| `GET /api/auth/session` | `OSPalVaultHTTPHandler.mHandleGetAPI` | `backend/server.py:1595` |
| `POST /api/auth/{login,logout,register,recover,reset}` | `mHandleAuthLogin` .. `mHandleAuthReset` | `backend/server.py:1931` |
| `GET\|POST /api/ingest/ping` | `OSPalVaultHTTPHandler.mHandleIngestPing` | `backend/server.py:1888` |
| `POST /api/ingest/batch` | `OSPalVaultHTTPHandler.mHandleIngestBatch` | `backend/server.py:1900` |
| `GET /api/user/{overview,sessions}` | `fBuildOverviewData`, `fQuerySessions` | `backend/server.py:1640` |
| `GET /api/user/computers` | `mHandleGetAPI` → `fQueryComputers` | `backend/server.py:1717` |
| `GET /api/user/sessions/<uid>` y `/export` | `fQuerySessionEvidence`, `fLoadSingleSessionWithEvents` + `backend/viewer.py` | `backend/server.py:1654` |
| `GET /api/user/sessions/<uid>?raw_seq=<n>` / `?match=<q>` | `fQuerySessionEvidence` | `backend/server.py:878` |
| `GET /api/user/sessions/<uid>?entry=<key>` / `?compact=1&after_seq=<n>&revision=<id>` | `fLoadSingleSessionWithEvents` → `fBuildSessionView` | `backend/server.py:1062` |
| `PATCH /api/user/account` | `OSPalVaultHTTPHandler.mHandleUserPatchAccount` | `backend/server.py:2187` |
| `POST /api/admin/sessions/deletion-preview` | `mHandleMutatingAPI` → `fSessionDeletion` | `backend/server.py:1802` |
| `DELETE /api/admin/sessions` | `mHandleMutatingAPI` → `fSessionDeletion` → `fRemoveSessionRows` | `backend/server.py:1803` |
| `GET /api/admin/{overview,ingestion,users,settings,audit}` | `OSPalVaultHTTPHandler.mHandleGetAPI` | `backend/server.py:1724` |
| `POST /api/admin/ingestion/{reveal-token,rotate-token}` | `mHandleAdminRevealToken`, `mHandleAdminRotateToken` | `backend/server.py:2295` |
| `POST\|PATCH\|DELETE /api/admin/users[/<id>]` | `mHandleAdminCreateUser`, `mHandleAdminPatchUser`, `mHandleAdminDeleteUser` | `backend/server.py:2388` |
| `PUT /api/admin/settings` | `OSPalVaultHTTPHandler.mHandleAdminPutSettings` | `backend/server.py:2556` |
| `deploy/install-update-reinstall-{debian,alpine}.sh` | `fMain` (`--install`, `--update`, `--reinstall`, `--uninstall`) | `deploy/install-update-reinstall-debian.sh:676` |

---

## 6. Análisis de impacto

- **Esquema `ospal_session_events` y contrato `/api/ingest/batch` (`backend/db.py`, `backend/ingest.py`)**: Contrato compartido con el emisor de los binarios `OSPal Corp` en `saas-ospal`. Renombrar claves o cambiar la semántica de `seq` afecta a la ingesta en vivo, a `fBuildSessionTimeline` (`backend/viewer.py`) y a `backend/openapi.py`. Mantener siempre compatibilidad hacia atrás en las claves entrantes.
- **`OSPALVAULT_MASTER_KEY` (`webapp.env` y `backend/db.py:170`)**: Cifra `ingest_tokens.token_enc` y `settings.smtp_password_enc`. Cambiar esta clave impide descifrar esos secretos guardados (aunque `token_hash` sigue autenticando a los clientes OSPal hasta rotar el token). Los instaladores conservan `OSPALVAULT_MASTER_KEY` en `--install` y `--update`.
- **Proxies de confianza y HAProxy (`deploy/haproxy.cfg`, `backend/server.py:383`)**: El puerto `11443` consume PROXY protocol desde `127.0.0.1`. Alterar `send-proxy` en `deploy/haproxy.cfg` sin alinear `fConsumeProxyProtocol` o `OSPALVAULT_TRUSTED_PROXIES` afecta a la atribución de IP y al limitador de tasa.
- **Catálogos de idioma (`frontend/locales/*.json`)**: Los cuatro archivos (`en-GB`, `en-US`, `es-AR`, `es-ES`) deben mantener exactamente las mismas claves.

---

## 7. Puntos de extensión

- **Agregar un nuevo tipo de evento forense enviado por OSPal**:
  1. Incorporar su texto buscable y sus contadores en `fExtractEventSearchText` y `fIngestBatch` (`backend/ingest.py`).
  2. Transformar el `event_type` en un elemento tipado dentro de `fClassifyEvent`, `fBuildSessionView` y `fExportSessionMarkdown` (`backend/viewer.py`).
  3. Pintar la tarjeta correspondiente en `fEntryBody` (`frontend/assets/session-format.js`) y agregar `timeline.kind_<nombre>` en los cuatro `frontend/locales/*.json`.
- **Agregar un nuevo endpoint bajo `/api/`**:
  1. Enrutar la URL en `mHandleGetAPI` o `mHandleMutatingAPI` (`backend/server.py`) exigiendo `mRequireSessionAPI(pRequireAdmin=..., pCheckCSRF=...)`.
  2. Documentarlo en `fBuildOpenAPISpec` (`backend/openapi.py`) para mantener `/api/doc/` sincronizado.
- **Agregar una nueva pestaña al dashboard**:
  1. Incluir su identificador en `sTabsAdmin` (y en `sTabsUser` si aplica a auditores) en `backend/server.py:101`.
  2. Registrar la entrada en `ldTabs` (`frontend/assets/app.js:14`), implementar su vista en `frontend/assets/views.js` y traducir `nav.<pestaña>` en los cuatro `frontend/locales/*.json`.

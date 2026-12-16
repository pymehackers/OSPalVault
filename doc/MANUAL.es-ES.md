# Manual de usuario y administración de OSPal Vault

Este MANUAL también está disponible en:\
[en-GB](MANUAL.en-GB.md), [en-US](MANUAL.md), [es-AR](MANUAL.es-AR.md), es-ES

## 1. Visión general

**OSPal Vault** es un servidor autoalojado (en infraestructura propia o nube privada) de auditoría forense de sesiones para organizaciones que dispongan de una suscripción **OSPal Corp** activa en [ospal.pymehackers.com](https://ospal.pymehackers.com/).

Al vincularlo con tu cuenta Corp:

- Cada instalación de OSPal autorizada bajo tu suscripción Corp sigue guardando las sesiones localmente en `~/.ospal/sessions/` **y además** transmite en tiempo real por HTTPS cada acción realizada hacia tu servidor OSPal Vault.
- Los empleados que utilizan OSPal no pueden apagar el envío, excluir comandos ni borrar eventos ya registrados: aunque un empleado ejecute `/undo` en su terminal o elimine `~/.ospal/sessions/` en su puesto de trabajo, OSPal Vault conserva intactos todos los eventos anteriores y marca visualmente la operación `/undo` en la línea temporal forense.
- Se registran también las herramientas rechazadas o bloqueadas, los comandos directos `! <comando>` lanzados por el usuario, el código completo y la salida de los scripts ejecutados, los diffs de archivos en modo Developer, y los hallazgos e informes finales del modo Hacker.
- Únicamente el titular de la cuenta **OSPal Corp** en `ospal.pymehackers.com` puede activar o pausar el envío a OSPal Vault (muy útil si el servidor de OSPal Vault va a estar apagado unos días por mantenimiento, evitando así que los binarios de OSPal sufran tiempos de espera de red).

---

## 2. Requisitos del servidor

- **Sistemas operativos soportados**: Debian 12/13 (o derivados) y Alpine Linux 3.20+.
- **Permisos**: Todas las instalaciones, actualizaciones y mantenimientos se ejecutan directamente con el usuario `root` (no se utiliza ni requiere `sudo`).
- **Puertos de red**:
  - Puertos públicos **`80/tcp`** (redirección HTTP a HTTPS + reto opcional HTTP-01 de Let's Encrypt) y **`443/tcp`** (interfaz web HTTPS y recepción `/api/ingest/*`), publicados por el HAProxy local.
  - Puertos internos en loopback **`127.0.0.1:11080`** y **`127.0.0.1:11443`**, escuchados exclusivamente por el servicio Python 3.13+ (`ospalvault`).
  - Puerto interno de PostgreSQL **`127.0.0.1:5432`**, con su tablespace dedicado en `/opt/ospalvault/db/`.

---

## 3. Instalación, actualización, reinstalación y desinstalación

### 3.1 Primera instalación

Inicia sesión como `root` en tu servidor Debian o Alpine y ejecuta:

**Debian**:

```bash
curl -fsSL -H 'Accept: application/vnd.github.raw+json' https://api.github.com/repos/pymehackers/OSPalVault/contents/deploy/install-update-reinstall-debian.sh | bash -s -- --install
```

**Alpine Linux**:

```bash
apk add bash curl && curl -fsSL -H 'Accept: application/vnd.github.raw+json' https://api.github.com/repos/pymehackers/OSPalVault/contents/deploy/install-update-reinstall-alpine.sh | bash -s -- --install
```

Opciones adicionales del instalador (añádelas detrás de `--install`, `--update` o `--reinstall`):

- `--domain vault.empresa.com`: define el dominio principal para el certificado TLS y el correo inicial del administrador.
- `--admin-email seguridad@empresa.com`: personaliza el correo del administrador inicial.
- `--trusted-proxy 10.8.11.1`: autoriza la IP de un balanceador externo situado por delante que envíe cabecera PROXY protocol al puerto `443`.
- `--yes`: modo no interactivo sin preguntas de confirmación.

### 3.2 Archivos obligatorios generados en `/root/`

Cada ejecución genera dos archivos protegidos con permisos `0600` propiedad de `root`:

1. `/root/webapp-install.log`: registro completo con marcas de tiempo de toda la instalación.
2. `/root/webapp-credentials.txt`: correo y contraseña del administrador web inicial, credenciales de PostgreSQL, el **Token Bearer de ingesta** (`ov_...`) y la **huella SHA-256 del certificado TLS**.

### 3.3 Actualizar un servidor ya instalado

La actualización conserva intactas todas las sesiones registradas, cuentas, ajustes, certificados TLS y tokens:

```bash
# Debian
curl -fsSL -H 'Accept: application/vnd.github.raw+json' https://api.github.com/repos/pymehackers/OSPalVault/contents/deploy/install-update-reinstall-debian.sh | bash -s -- --update

# Alpine Linux
curl -fsSL -H 'Accept: application/vnd.github.raw+json' https://api.github.com/repos/pymehackers/OSPalVault/contents/deploy/install-update-reinstall-alpine.sh | bash -s -- --update
```

En la primera actualización a la versión 1.1.0, el servicio añade los campos del visor y reconstruye en segundo plano los índices y contadores de las sesiones existentes. Durante este proceso el panel avisa de que los resultados son provisionales. Si se interrumpe, continúa al arrancar de nuevo. El contenido original y el criterio de retención se conservan.

La versión 1.2.0 incorpora el esquema 3 con la actualización habitual. La actualización no ejecuta ningún borrado manual. Los permisos de los auditores y la retención automática configurada se mantienen.

### 3.4 Reinstalar desde cero o desinstalar

- `--reinstall`: borra la base de datos y `/opt/ospalvault/` y realiza una instalación limpia con credenciales nuevas.
- `--uninstall`: elimina el servicio, la base de datos, el tablespace, el usuario del sistema y `/opt/ospalvault/`.

---

## 4. Conectar OSPal Vault con `ospal.pymehackers.com`

1. Entra en la consola web de tu OSPal Vault en `https://<ip-o-fqdn-de-tu-servidor>/` con las credenciales de `/root/webapp-credentials.txt` (o léelo directamente desde ese archivo).
2. Abre la sección **Ingesta** (`/admin/dashboard/ingestion/`) en la barra lateral izquierda. Verás tres datos listos para copiar:
   - **IP o FQDN del servidor** (y puerto HTTPS, por defecto `443`).
   - **Token Bearer de ingesta** (`ov_...`).
   - **Huella SHA-256 del certificado TLS** (64 caracteres hexadecimales; **obligatoria** en direcciones IP y certificados autofirmados, y opcional únicamente cuando tu OSPal Vault utiliza un certificado de una CA pública como Let's Encrypt sobre un FQDN).
3. Inicia sesión en [ospal.pymehackers.com](https://ospal.pymehackers.com/auth/login/) con la cuenta titular de la suscripción **OSPal Corp**.
4. Abre la pestaña **Vault** (`/user/dashboard/vault/`):
   - Activa el interruptor **Enviar sesiones a OSPal Vault**.
   - Introduce la IP o FQDN de tu servidor OSPal Vault (y el puerto si no es `443`), pega el **Token de ingesta** y pega la **huella SHA-256 TLS** (obligatoria en servidores por IP o red privada con certificado autofirmado para fijar criptográficamente el certificado sin aceptar jamás certificados en el primer uso).
   - Pulsa **Guardar**.
5. Desde ese instante, `ospal.pymehackers.com` entrega esa configuración firmada con Ed25519 en cada lease y heartbeat a todos los binarios de OSPal activados con tu licencia Corp, sin tocar nada en los equipos de los empleados. Cada lote de sesión viaja protegido frente a ataques Man-in-the-Middle mediante **dos capas criptográficas independientes**: HTTPS TLS 1.2/1.3 con secreto perfecto hacia delante (fijado por huella SHA-256 o validado contra CA+SAN e inmune a variables de proxy/CA del entorno) **y** cifrado autenticado extremo a extremo `ospalvault-aes256gcm-v1` (`AES-256-GCM` + `HKDF-SHA256`) bidireccional que jamás envía en claro ni el texto de las sesiones ni el token de ingesta.
6. **Interruptor de mantenimiento**: cuando sepas que tu servidor OSPal Vault va a estar caído temporalmente, desactiva el interruptor en `ospal.pymehackers.com`. En el siguiente ciclo de heartbeat/lease, todos los binarios dejarán de intentar conectar con OSPal Vault (evitando timeouts) y registrarán las sesiones únicamente en local hasta que vuelvas a activarlo.

---

## 5. Uso de la interfaz web

La interfaz se adapta desde pantallas de escritorio (`> 1024px`) hasta teléfonos móviles (`320px`–`430px`), dispone de modo oscuro y claro en la barra superior y de un selector compacto con bandera + código de idioma (`en-GB`, `en-US`, `es-AR`, `es-ES`) a la derecha del todo. Todas las fechas se muestran en UTC con el formato `YYYY/MM/DD@HH:MM:SS.mmm`.

### 5.1 Panel de Administrador (`/admin/dashboard/`)

- **Resumen** (`/admin/dashboard/overview/`): sesiones totales, ordenadores activos en 24 h, eventos conservados, señales forenses (acciones `/undo` + herramientas rechazadas), desglose por modo (`basic`, `sysadmin`, `developer`, `hacker`), salud de disco y PostgreSQL, y últimas sesiones.
- **Ordenadores** (`/admin/dashboard/computers/`): inventario de instalaciones OSPal que han reportado, usuarios del SO observados, sistema operativo, versión de OSPal, IP de origen y acceso directo a sus sesiones.
- **Sesiones** (`/admin/dashboard/sessions/`). Los títulos enlazan al visor y permiten abrir una sesión en otra pestaña. **Volver** recupera los filtros, la página y la posición de la lista en la misma pestaña. En pantallas estrechas los resultados se presentan como fichas.
  - Al cambiar cualquier desplegable, la lista vuelve a la primera página y aplica todos los filtros actuales, incluidos el texto y las fechas. Si solo cambias el texto o las fechas, pulsa **Buscar**.
  - **Buscar** admite hasta ocho términos diferentes e ignora mayúsculas y tildes. Cada palabra debe aparecer en la sesión, aunque esté en otro evento o en los datos de cabecera. La búsqueda de una IP en el contenido es independiente del filtro por última IP de origen.
  - **Más filtros** permite acotar por fecha de inicio inclusiva en UTC, usuario del sistema, IP, herramienta, tipo, estado y actividad reciente. Los filtros de herramienta, tipo y estado se aplican al mismo registro. La selección de ordenador muestra nombre, usuarios e ID de activación. En **Resumen** los modos, los rechazos y las acciones `/undo` enlazan a sus sesiones. Una sesión puede contener varios rechazos.
  - **Turnos** agrupa cada petición con sus acciones y respuestas. Cada bloque se puede plegar. Los cambios de contexto y comandos directos independientes conservan su posición. Los números de secuencia enlazan con los registros de origen.
  - **Barras de mensajes.** La barra izquierda identifica el tipo de mensaje con los colores predeterminados de TUI Advanced (`green-terminal`). El gris identifica al empleado, el azul oscuro a OSPal, el azul acero al razonamiento, el negro a los comandos, el marrón a los scripts y el magenta a las habilidades. El color se conserva al buscar y al deshacer un turno. Vault no recibe los colores personalizados de cada terminal.
  - **Eventos** muestra una fila por registro guardado. Al desplegarla se ven la hora de recepción y el contenido almacenado. **Ver en contexto** lleva a la acción asociada. Se puede copiar el enlace de una secuencia y abrirlo con una cuenta autorizada. Un salto de numeración puede deberse a una reanudación.
  - **Estados.** Una propuesta o un inicio sin resultado se distinguen de una ejecución finalizada. El contador de ejecuciones incluye comandos directos y resultados de herramientas con ejecución confirmada, incluidos fallos y cancelaciones. Las llamadas rechazadas o sin confirmación se distinguen de esas ejecuciones. Una denegación y la respuesta técnica correspondiente pueden aparecer como dos registros del mismo intento. El número de archivos corresponde a rutas distintas de ediciones `dev.edit` completadas con ruta disponible.
  - **Detalles.** Las acciones muestran duración, código de salida, destino, script, cambios por línea y errores cuando esos datos constan. Los hallazgos muestran su gravedad y los informes su ruta. El recuadro muestra el código Markdown del mensaje, incluidos los espacios y saltos de línea. El razonamiento del modelo y la respuesta de OSPal usan la misma fuente monoespaciada y el mismo tamaño. En pantallas pequeñas, el tamaño se ajusta a la vez para todo el texto monoespaciado. Despliega **Mensaje renderizado** debajo para ver la versión con formato. En los eventos JSON, **Texto original** muestra el registro tal como se guardó. **Cargar el contenido completo** recupera campos largos. Un aviso de recorte durante la ingesta indica que solo se recibió o conservó una parte. Si un registro resulta ilegible, los posteriores siguen disponibles.
  - **Buscar dentro de esta sesión** localiza los términos por separado. **Anterior** y **Siguiente** llevan a la entrada correspondiente. **Solo coincidencias** oculta el resto en pantalla. El visor identifica las coincidencias en los datos de la sesión. Los selectores de tipo, estado y herramienta se pueden combinar.
  - **Deshacer y rehacer.** La marca de deshecho enlaza con la acción `/undo` y esta con sus eventos afectados cuando consta el rango. Una acción `/redo` queda en la cronología. Estas marcas describen el historial del cliente y no demuestran que se haya revertido un efecto externo.
  - **Actividad reciente** indica un evento en los últimos 15 minutos. La recepción puede ser posterior. **Actualizar automáticamente** consulta los cambios cada cuatro segundos mientras la pestaña está visible. Al leer el final se siguen las novedades, y al leer más arriba aparece un aviso. Si la red falla se conserva la última lectura con una advertencia.
  - **Exportar sesión completa** incluye todos los registros almacenados en JSONL o una reconstrucción legible en Markdown, independientemente de los filtros de pantalla.
  - **Eliminar sesiones (solo administradores).** La acción borra de Vault cada sesión completa con todos sus eventos, aunque el visor muestre solo algunas coincidencias.
    - **Una sesión.** Pulsa **Eliminar** en su fila o **Eliminar sesión** en el detalle.
    - **Varias sesiones.** Marca las casillas de las filas o **Seleccionar esta página**. Puedes cambiar de página sin perder la selección. Cambiar los filtros o volver a enviar la búsqueda la reinicia. Pulsa **Eliminar seleccionadas**.
    - **Un grupo.** Aplica los filtros de ordenador, usuario, modo, fecha de inicio u otros criterios. Con las casillas vacías, pulsa **Eliminar grupo filtrado**. Se incluyen todas las páginas. Si hay una selección manual, usa **Quitar selección** para volver a la opción de grupo.
    - **Todas las sesiones.** Sin filtros, selecciona la página completa. Si hay más páginas aparece un botón independiente para incluirlas todas. Si solo hay una, **Eliminar seleccionadas** abarca la página completa.
    - **Confirmación.** Comprueba las cantidades de sesiones, eventos y ordenadores, el aviso de actividad reciente y la muestra de hasta diez sesiones. Para eliminar varias, escribe el número de sesiones indicado. Puedes cancelar antes de pulsar **Eliminar definitivamente**. La confirmación caduca a los cinco minutos. Si cambian las sesiones o los eventos entre la vista previa y la confirmación, revisa de nuevo la selección.
    - **Después del borrado.** No hay papelera ni opción de deshacer en Vault. Las copias de seguridad y los archivos locales permanecen intactos. Se ignoran los reenvíos de los eventos borrados. Si el cliente envía eventos nuevos de la misma sesión, esta puede reaparecer con esos eventos. El ordenador permanece en el inventario con los contadores actualizados. En **Ajustes** se muestran los borrados que figuran entre las últimas 100 acciones administrativas, con la cuenta, fecha UTC, IP y cantidades.
- **Ingesta** (`/admin/dashboard/ingestion/`): mostrar, copiar o rotar el Token de ingesta, copiar la huella SHA-256 TLS, revisar intentos de ingesta rechazados y abrir Swagger (`/api/doc/`).
- **Usuarios** (`/admin/dashboard/users/`): alta de cuentas de **Auditor** (solo lectura y exportación) o **Administrador**, cambio de rol, activación/desactivación y borrado (protegiendo siempre al último administrador activo).
- **Ajustes** (`/admin/dashboard/settings/`): caducidad de sesión web, retención opcional en días (`0` desactiva la eliminación automática), umbral de aviso de disco, autorregistro opcional en `/auth/register/`, correo SMTP para `/auth/recover/` e historial de inicios de sesión web.
- **Cuenta** (`/admin/dashboard/account/`): actualizar nombre, cambiar contraseña y abrir `/api/doc/`.

### 5.2 Panel de Auditor (`/user/dashboard/`)

Los usuarios no administradores operan en `/user/dashboard/` (`overview/`, `computers/`, `sessions/`, `account/`), pudiendo buscar, auditar, seguir sesiones en vivo y exportar informes forenses en JSONL o Markdown sin permiso para borrar registros ni alterar tokens o ajustes.

El inventario de **Ordenadores** se abre directamente en `/user/dashboard/computers/`.

### 5.3 Documentación interactiva de la API (`/api/doc/`)

Toda la superficie `/api/*` está documentada con estilo Swagger en `/api/doc/` (`/api/doc/openapi.json`), accesible únicamente para usuarios con sesión iniciada.

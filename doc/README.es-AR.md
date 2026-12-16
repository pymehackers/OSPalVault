# OSPal Vault

Este README también está disponible en:\
[en-GB](README.en-GB.md), [en-US](../README.md), es-AR, [es-ES](README.es-ES.md)

## Qué es

OSPal Vault es un servidor autoalojado de auditoría forense de sesiones para organizaciones con suscripción **OSPal Corp** activa en [ospal.pymehackers.com](https://ospal.pymehackers.com/).

Una vez instalado OSPal Vault en tu propio servidor Debian o Alpine Linux y configurada su IP o FQDN en la pestaña **Vault** de tu panel de cliente en `ospal.pymehackers.com`, cada instalación de OSPal activada con esa licencia Corp envía automáticamente una copia de todas las sesiones, mensajes, razonamientos del modelo, comandos ejecutados o rechazados, scripts, ediciones y hallazgos de seguridad de los empleados, además de guardarlos localmente en `~/.ospal/sessions/`. Los empleados no pueden desactivar, filtrar ni borrar lo que se registra.

Desde **Computadoras** (`/admin/dashboard/computers/` o `/user/dashboard/computers/`) se puede acceder a las sesiones de cada computadora. En **Sesiones**, el visor agrupa las conversaciones por turnos y enlaza cada acción con sus eventos originales. Las barras laterales usan los colores predeterminados de TUI Advanced. El Markdown, los razonamientos y el código comparten tipografía y tamaño. La versión con formato se puede desplegar debajo. La lista se actualiza al elegir un filtro desplegable. También permite buscar por fecha, revisar cambios de archivos y distinguir las órdenes ejecutadas de las rechazadas.

Los administradores pueden eliminar sesiones completas de forma individual, por selección o por grupo filtrado. Cada borrado queda registrado. Los auditores tienen acceso de solo lectura.

## Capturas de pantalla

![Panel de OSPal Vault](screenshot.png)

## Instalación

Ejecutalo como `root` en un servidor o contenedor dedicado.

**Debian**:

```bash
curl -fsSL -H 'Accept: application/vnd.github.raw+json' https://api.github.com/repos/pymehackers/OSPalVault/contents/deploy/install-update-reinstall-debian.sh | bash -s -- --install
```

**Alpine Linux**:

```bash
apk add bash curl && curl -fsSL -H 'Accept: application/vnd.github.raw+json' https://api.github.com/repos/pymehackers/OSPalVault/contents/deploy/install-update-reinstall-alpine.sh | bash -s -- --install
```

Al terminar la instalación, consultá `/root/webapp-credentials.txt` para obtener las credenciales del administrador inicial, el Token Bearer de ingesta y la huella SHA-256 TLS que tenés que pegar en tu panel Corp de `ospal.pymehackers.com`.

## Leé la documentación

Explorá:

- [doc/MANUAL.es-AR.md](MANUAL.es-AR.md): cómo instalarlo, conectarlo con `ospal.pymehackers.com`, gestionar cuentas de auditores y auditar las sesiones de los empleados.
- [doc/CODE.es-AR.md](CODE.es-AR.md): referencia técnica quirúrgica del código para programadores y modelos de IA.

## Patrociná este proyecto

- **[Contratame](mailto:nipegun@gmail.com?subject=I%20want%20to%20hire%20you%21)** para agregar funciones nuevas.
- **GitHub Sponsors.** [github.com/sponsors/nipegun](https://github.com/sponsors/nipegun).

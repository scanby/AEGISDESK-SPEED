# AEGISDESK SPEED v0.2.0 — Interfaces gráficas amarillas, dos modos de trabajo y actualización silenciosa

Esta versión convierte a AEGISDESK SPEED en un producto de soporte técnico
listo para usar: **interfaz gráfica para el Cliente y para el Servidor de
soporte**, sin licencias, sin planes de pago y sin VPS.

## Descargas

| Instalador | Para quién | Qué incluye |
|---|---|---|
| **`AegisDesk-Client-v0.2.0-windows-x86_64.zip`** | Computadores que dan o reciben soporte | Interfaz Cliente, conexión 1 a 1, herramientas y desinstalador |
| **`AegisDesk-Server-v0.2.0-windows-x86_64.zip`** | Técnico / centro de soporte | Consola gráfica, agenda de contactos, solicitudes, bitácora y desinstalador |

Dentro de cada ZIP: `install-*.ps1`, `uninstall-*.ps1`, `aegis.exe`,
`aegis-ui.exe`, `INSTALL.md`, `PRODUCTO_SOPORTE.md` y `WINDOWS_COMPAT.md`.

## Instalación (Windows 7 SP1 → Windows 11)

```powershell
powershell -ExecutionPolicy Bypass -File .\install-client.ps1
powershell -ExecutionPolicy Bypass -File .\install-server.ps1
```

No requiere permisos de administrador; crea accesos directos en Menú Inicio y
Escritorio, y una entrada en «Agregar o quitar programas».

## Novedades

### Interfaces gráficas
- Paleta **amarilla/carbón**, limpia, rápida y funcional, inspirada en lo mejor
  de AnyDesk sin ser una copia.
- **Cliente:** ID visible, «Pedir soporte», conexión 1 a 1 con dirección + ID,
  diálogo de autorización por conexión y aviso visible cuando el equipo está
  siendo controlado.
- **Servidor:** Inicio, Contactos, Solicitudes, Monitores, Procesos, Archivos,
  Bitácora, Ajustes y vista de sesión con pantalla remota.

### Dos formas de trabajar
- **Cliente ↔ Cliente:** sin contactos ni historial; cada conexión necesita
  autorización del usuario del otro equipo.
- **Cliente ↔ Servidor:** el técnico guarda equipos como contactos y accesos
  directos, atiende solicitudes y conecta sin pedir autorización; el cliente ve
  siempre una notificación de control remoto.
- Sin límites de uso ni de conexiones.

### Herramientas
- Agenda con nombre, ID, acceso directo, historial de conexiones y notas.
- Monitores de CPU, RAM y discos; administración de procesos con terminación
  por PID (local o remota).
- Transferencia de archivos en ambas direcciones, con verificación y guardado
  en `Descargas\AegisDesk`.

### Actualización silenciosa
- Comprobación al iniciar y cada 6 horas desde GitHub Releases.
- Descarga del paquete correcto (Cliente o Servidor), verificación SHA256,
  reemplazo al salir y reinicio automático. Configurable en Ajustes.

### Seguridad
- Enlace cifrado con AEAD, clave derivada del código de emparejamiento.
- Aviso anti-fraude y diseño sin telemetría ni servicios residentes.

## Uso rápido

- **En el técnico:** abrir «AegisDesk Servidor de soporte» → pestaña Contactos →
  añadir equipo → «Conectar».
- **En el usuario:** abrir «AegisDesk Cliente» → compartir el ID → permitir la
  solicitud cuando aparezca.
- **Entre dos clientes:** «Conectar con otro equipo» → dirección `IP:7071` +
  ID del otro equipo → autorizar en el otro extremo.

## Verificación

- Tests del workspace: 98, 0 fallos.
- `clippy --workspace --all-targets -D warnings`: limpio.
- `cargo fmt --check`: limpio.
- Ambas ventanas arrancan y permanecen abiertas en Windows.

Código: https://github.com/scanby/AEGISDESK-SPEED · Licencia AGPL-3.0.

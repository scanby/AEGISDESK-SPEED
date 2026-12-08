# Plan de trabajo — Interfaces gráficas y producto final AEGISDESK SPEED

**Fecha:** 08-dic-2026
**Objetivo:** dos instalables nativos para Windows (7 → 11), con interfaz gráfica
intuitiva, paleta amarilla, inspirada en lo mejor de AnyDesk (limpia, rápida y
funcional), sin licencias, sin planes de pago y sin VPS.

## Principios del producto

1. **Sin límites** de uso ni de conexiones a otros equipos.
2. **Dos formas de trabajar:**
   - **Cliente ↔ Cliente (1 a 1):** no guarda contactos. Cada conexión requiere
     autorización explícita del usuario del equipo remoto.
   - **Cliente ↔ Servidor de soporte:** el servidor guarda equipos como contactos,
     atiende solicitudes y puede conectar sin pedir autorización cada vez; el
     equipo cliente siempre ve una **notificación** de que está siendo controlado.
3. **Actualización silenciosa** desde el repositorio: cuando se publica una
   release, ambos programas se actualizan solos y se reinician.
4. **Windows 7 SP1 → Windows 11**, instaladores nativos, sin dependencias pesadas.
5. **Bajo consumo:** binarios optimizados, repintado limitado, sin servicios
   residentes innecesarios.

## Fases

### Fase G1 — Sistema de diseño (tema amarillo)
- Crate `aegis-theme`: paleta (`Ámbar`, `Carbón`, `Marfil`), estilos egui,
  tarjetas, badges, botones y barras de estado.
- Aplicación consistente en ambas ventanas.

### Fase G2 — Enlace de comunicación (`aegis-link`)
- Protocolo acotado sobre TCP con tramas cifradas (AEAD con clave derivada).
- Mensajes: `Hello`, `Solicitud`, `Aceptar`, `Rechazar`, `Notificación`,
  `Datos` (pantalla, entrada, archivos), `Adiós`.
- Servidor de soporte: escucha y atiende **muchos** clientes.
- Cliente 1 a 1: modo anfitrión temporal con código de un solo uso.
- Diferencia de autorización: cliente exige aprobación; servidor no.

### Fase G3 — Interfaz del Cliente
- Inicio: **Mi ID**, botones «Pedir soporte» y «Conectar con otro equipo».
- Diálogo de autorización (aprobación por conexión, nunca se guarda contacto).
--barra de estado con modo, cifrado y latencia.
- Overlay de **«Tu equipo está siendo controlado»** con botón «Finalizar sesión».
- Panel de sesión: pantalla remota, herramientas rápidas (monitores, procesos,
  archivos) cuando corresponda.

### Fase G4 — Interfaz del Servidor de soporte
- Barra lateral: Inicio, Contactos, Solicitudes, Monitores, Procesos, Archivos,
  Bitácora, Ajustes.
- **Inicio:** accesos directos en tarjetas, solicitudes pendientes, actividad.
- **Contactos:** alta, nombre, ID, acceso directo, historial de conexiones,
  notas/bitácora y búsqueda.
- **Solicitudes:** aceptar/rechazar peticiones entrantes de clientes.
- **Monitores:** CPU, RAM, discos con barras de uso en tiempo real.
- **Procesos:** tabla ordenable y terminación por PID.
- **Archivos:** envío y recepción con progreso.
- **Ajustes:** escucha, puerto, actualizaciones, tema.

### Fase G5 — Actualizador silencioso (`aegis-update`)
- Consulta `releases/latest` de GitHub.
- Descarga el ZIP del instalador correspondiente (Client/Server).
- Verifica `SHA256SUMS.txt`.
- Aplica el reemplazo al salir y reinicia la aplicación.
- Se puede activar/desactivar desde Ajustes.

### Fase G6 — Instaladores nativos y compatibilidad
- PowerShell sin privilegios elevados (por usuario, funciona en Win7).
- Accesos directos en Menú Inicio y Escritorio, entrada en «Desinstalar».
- Desinstaladores que limpian archivos y atajos.
- Perfil de release optimizado (tamaño y memoria) y documentación Win7.

### Fase G7 — Verificación
- `cargo test --workspace`, `clippy -D warnings`, `fmt --check`, `cargo audit`.
- Prueba de las dos GUI en local con dos procesos.
- Verificación de tramas del enlace y del actualizador (tests).

### Fase G8 — Release
- Tag `v0.2.0`.
- Assets: `AegisDesk-Client-v0.2.0-windows-x86_64.zip`,
  `AegisDesk-Server-v0.2.0-windows-x86_64.zip`, fuente y `SHA256SUMS.txt`.
- Notas de release actualizadas y publicadas.

## Entregable final

Dos descargables en el release: **Cliente** y **Servidor de soporte**, cada uno
con instalador nativo, interfaz gráfica amarilla, herramientas de soporte,
actualización silenciosa y el modo de conexión que corresponda.

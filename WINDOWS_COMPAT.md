# Compatibilidad con Windows

AEGISDESK SPEED se distribuye para **Windows de 64 bits**, desde **Windows 7 SP1**
hasta **Windows 11**.

## Requisitos

| Sistema | Requisito |
|---|---|
| Windows 7 SP1 | Actualización de plataforma KB2670838 y Universal C Runtime (KB2999226) |
| Windows 8 / 8.1 | Universal C Runtime incluido en actualizaciones |
| Windows 10 / 11 | Sin requisitos adicionales |

## Instalación

No se necesita cuenta de administrador: el instalador coloca los programas en
`%LOCALAPPDATA%\Programs\AegisDesk Cliente` y `%LOCALAPPDATA%\Programs\AegisDesk Server`.
Con `-System` se instala en `%ProgramFiles%` (requiere elevación).

```powershell
powershell -ExecutionPolicy Bypass -File .\install-client.ps1
powershell -ExecutionPolicy Bypass -File .\install-server.ps1
```

## Consumo de recursos

- Perfil de release con `strip`, `lto = "thin"`, `codegen-units = 1` y `panic = "abort"`.
- Sin servicios residentes: los programas solo se ejecutan cuando se abren.
- Repintado limitado a ~6 fps en reposo y ~20 fps durante una sesión.
- Sin telemetría ni procesos en segundo plano permanentes.

## Actualizaciones

Ambos programas comprueban GitHub Releases al iniciar y cada 6 horas. Si hay una
versión nueva, descargan el paquete, verifican el SHA256, reemplazan los
ejecutables al salir y se reinician. Se puede desactivar en **Ajustes**.

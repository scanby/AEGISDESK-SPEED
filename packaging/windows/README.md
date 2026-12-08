# AEGISDESK SPEED — instalador de Windows (v0.1.0)

Este paquete contiene:

- `aegis.exe` — CLI / servidor de relay / servidor web / demos.
- `aegis-ui.exe` — interfaz de escritorio (aviso anti-fraude y aprobación JIT).
- `install.ps1` — instalador por usuario (o con `-System` para equipo).
- `uninstall.ps1` — desinstalador.
- `README.md`, `RELEASE_NOTES_v0.1.0.md`, `sbom.spdx.json`.

## Instalación (por usuario, sin administrador)

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

Instala en `%LOCALAPPDATA%\Programs\AEGISDESK SPEED` y crea un acceso directo en el menú de inicio.

## Instalación para todo el equipo (requiere administrador)

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1 -System -AddToPath
```

## Uso

```powershell
aegis doctor
aegis session-demo
aegis web-serve --listen 127.0.0.1:8080
aegis-ui
```

## Desinstalación

```powershell
powershell -ExecutionPolicy Bypass -File .\uninstall.ps1
```

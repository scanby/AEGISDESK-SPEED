# AEGISDESK SPEED — Plataforma de soporte técnico (enfoque real)

**Decisión de producto (08-dic-2026):** eliminar licencias, planes de pago y dependencia de VPS. El producto se centra en funcionar.

## 1. Dos instaladores

| Instalador | Para qué sirve | Modo de conexión |
|---|---|---|
| **AegisDesk Client** | Equipo que da o recibe soporte | 1 a 1 entre clientes; **sin registro** de la llamada |
| **AegisDesk Server** | Centro de soporte (técnico) | Gestiona **varios clientes** y guarda sus contactos; **con registro** de conexiones |

### Cliente (1 a 1)
- Dos clientes se conectan directamente por ID + contraseña.
- No hay servidor central ni historial: la sesión termina y no queda registro.
- Ideal para ayuda puntual entre dos personas.

### Servidor (centro de soporte)
- Escucha conexiones entrantes de clientes.
- Mantiene una **agenda de contactos/equipos**: nombre, ID, notas, bitácora.
- Cada equipo puede guardarse como **acceso directo** con nombre.
- Registra **todas las conexiones** con ese equipo, con notas y bitácora de trabajos.

## 2. Requisitos funcionales del soporte técnico

1. **Agenda de equipos/contactos** con nombre y ID.
2. **Accesos directos guardados** a cada computador.
3. **Historial de conexiones** por equipo.
4. **Bitácora / notas** de trabajos realizados.
5. **Monitores**: hardware (CPU, RAM, disco), procesos en ejecución.
6. **Administración de procesos**: listar y terminar.
7. **Transferencia de archivos en ambas direcciones**.
8. **E2E cifrado** y aviso anti-fraude (ya implementado).

## 3. Arquitectura simplificada (sin nube)

```
[Cliente A]  ---1 a 1 (ID+pass)---  [Cliente B]      sin registro

[Cliente] ---> [Servidor de soporte] ---> [Técnico/consola]
                      |
                      + agenda + accesos directos
                      + historial + bitácora
                      + monitores + procesos + archivos
```

El "servidor" es un programa que corre en el PC del técnico o en un equipo de la red local. No requiere VPS ni dominio público; funciona en LAN.

## 4. Estado de implementación

- ✅ Núcleo criptográfico, sesión E2E, anti-replay, TLS.
- ✅ Relay en memoria y cliente web WebRTC.
- ✅ Auditoría encadenada y grabación cifrada.
- ✅ Agenda de contactos, accesos directos, historial de conexiones y bitácora (`aegis-support`).
- ✅ Monitores de hardware y procesos (`sysinfo`): CPU, RAM, discos, lista de procesos y terminación por PID.
- ✅ Transferencia de archivos en ambas direcciones (chunking y reensamblado).
- ✅ **Interfaces gráficas amarillas** para Cliente y Servidor (`aegis-ui` + `aegis-theme`).
- ✅ Enlace cifrado con dos modos: 1 a 1 con autorización y servidor con aviso al cliente (`aegis-link`).
- ✅ Actualización silenciosa desde GitHub Releases (`aegis-update`).
- ✅ Dos instaladores nativos: `AegisDesk-Client-v0.2.0-windows-x86_64.zip` y `AegisDesk-Server-v0.2.0-windows-x86_64.zip`.
- ⏳ Captura de pantalla continua del escritorio: el backend GDI existe y la sesión transporta fotogramas; queda afinar el envío periódico y la inyección de teclado/ratón en el equipo anfitrión.

## 5. Notas

Se descartan: licencias, planes de pago, cobros, EPS y dependencia de VPS. El objetivo es un producto de soporte técnico que funcione en la práctica.

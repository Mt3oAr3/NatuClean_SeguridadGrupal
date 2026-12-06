# Control 2 – Bloqueo por Anomalías y Monitoreo

**Responsable:** Kevin Bryan Parra – Desarrollo backend (Bloqueo y Monitoreo)  
**Rama:** `feat/anomaly-block`  
**Riesgos que mitiga:** **R01** (fuerza bruta / relleno de credenciales sobre el login), **R04** (repudio por ausencia de registros de seguridad) y **R08/R12** (detección de anomalías por IP).

---

## 1. Objetivo

Frenar ataques de fuerza bruta y registrar eventos de seguridad estructurados para evitar el repudio:

1. **Monitoreo estructurado (`config/security_logger.php`):** registrar en `logs/security.log` (protegido contra acceso web mediante `logs/.htaccess`) la fecha/hora ISO-8601, IP de origen, usuario intentado, endpoint, agente de usuario y tipo de evento (`LOGIN_FAIL`, `ACCOUNT_LOCKED`, `RATE_LIMIT_EXCEEDED`, `LOGIN_SUCCESS`, `ACCOUNT_UNLOCKED`, `ANOMALY_ALERT`).
2. **Bloqueo automático por anomalías (`config/anomaly_blocker.php` + `controller/c_usuarios.php`):** contabilizar los intentos fallidos consecutivos en `tbl_usuarios` (y en `tbl_bloqueos_anomalia` para IP y usuarios no registrados). Al llegar al umbral (**5 fallos consecutivos** por cuenta o **10 fallos** desde la misma IP), bloquear temporalmente por **15 minutos (900 s)**, responder `HTTP 423 Locked` con cabecera `Retry-After: <segundos>` y emitir una alerta `ALERT` en `logs/security.log`.

---

## 2. Alineación normativa

| Marco | Control | Cómo lo cumple esta implementación |
| --- | --- | --- |
| **ISO/IEC 27002:2022** | `8.16` Actividades de monitoreo | Registra en `logs/security.log` cada fallo de autenticación, acceso exitoso, bloqueo por fuerza bruta y evento anómalo con marca temporal, IP, usuario y endpoint. |
| **NIST SP 800-53 Rev. 5** | `AC-7` Intentos de inicio de sesión fallidos | Limita los intentos consecutivos inválidos a 5 fallos y bloquea automáticamente la cuenta durante 15 minutos (`AB_BLOQUEO_USUARIO_SEG = 900`). |
| **NIST SP 800-53 Rev. 5** | `SI-4` Monitoreo del sistema | Genera alertas estructuradas (`severity: "ALERT"`) cuando se detectan patrones anómalos de fuerza bruta por cuenta o por IP. |
| **NCI (CGE)** | `410-14` y `410-05` | Mantiene bitácoras protegidas contra acceso web no autorizado (`logs/.htaccess`) y expone consulta controlada solo para administradores. |

---

## 3. Archivos del control

| Archivo | Rol |
| --- | --- |
| `config/security_logger.php` | Registrador estructurado en formato JSON Lines (`logs/security.log`) con protección contra *Log Injection*. |
| `config/anomaly_blocker.php` | Contabilización de fallos consecutivos, bloqueo temporal (15 min), respuesta `HTTP 423 Locked` + `Retry-After` y respaldo en archivos JSON si MariaDB falla. |
| `database/anomaly_blocker.sql` | Script SQL que añade `intentos_fallidos`, `bloqueado_hasta` y `ultimo_intento_fallido` a `tbl_usuarios` y crea `tbl_bloqueos_anomalia`. |
| `controller/c_usuarios.php` | Integra verificación previa de bloqueo, conteo de fallos, reinicio tras login exitoso y endpoints administrativos (`security_logs`, `unlock_account`). |
| `logs/.htaccess` | Bloquea el acceso HTTP directo al directorio `logs/` en Apache 2.4 y 2.2 (`Require all denied` / `Deny from all`). |
| `logs/.gitignore` | Evita versionar archivos `.log` locales manteniendo protegida la carpeta en Git. |

---

## 4. Funcionamiento detallado

### 4.1 Flujo en `controller/c_usuarios.php?action=login`

1. **Verificación previa (`ab_verificar_bloqueo`):** antes de consultar contraseñas con `password_verify()`, se verifica si la IP o el usuario tienen un bloqueo vigente (`bloqueado_hasta > time()`). Si existe, se registra una alerta y se responde `HTTP 423 Locked` con `Retry-After`. Si el bloqueo ya expiró, se limpia automáticamente.
2. **Autenticación fallida (`ab_registrar_fallo`):**
   - Incrementa `intentos_fallidos` en `tbl_usuarios` (o en `tbl_bloqueos_anomalia` si el usuario no existe) y el contador por IP.
   - Escribe el evento `LOGIN_FAIL` en `logs/security.log`.
   - Al alcanzar **5 fallos consecutivos**, fija `bloqueado_hasta = time() + 900`, escribe una alerta `ACCOUNT_LOCKED` en `logs/security.log` y responde:
     ```http
     HTTP/1.1 423 Locked
     Retry-After: 900
     Content-Type: application/json; charset=utf-8

     {"error":"Cuenta bloqueada temporalmente por multiples intentos fallidos. Intente nuevamente en 15 minuto(s).","locked":true,"retry_after":900,"motivo":"cuenta"}
     ```
3. **Autenticación exitosa (`ab_reiniciar_intentos`):** reinicia `intentos_fallidos = 0` y `bloqueado_hasta = NULL`, regenera el ID de sesión (`session_regenerate_id(true)`) y registra `LOGIN_SUCCESS`.

### 4.2 Ejemplo de registros en `logs/security.log`

```json
{"timestamp":"2026-12-06T16:40:01-05:00","severity":"WARNING","event":"LOGIN_FAIL","ip":"127.0.0.1","username":"admin","endpoint":"POST /NatuClean_SeguridadGrupal/controller/c_usuarios.php?action=login","user_agent":"curl/8.x","details":{"razon":"Contraseña incorrecta.","intentos_cuenta":1,"umbral_cuenta":5,"intentos_ip":1,"umbral_ip":10}}
{"timestamp":"2026-12-06T16:40:05-05:00","severity":"ALERT","event":"ACCOUNT_LOCKED","ip":"127.0.0.1","username":"admin","endpoint":"POST /NatuClean_SeguridadGrupal/controller/c_usuarios.php?action=login","user_agent":"curl/8.x","details":{"tipo_bloqueo":"cuenta","intentos_fallidos":5,"duracion_seg":900,"retry_after":900,"bloqueado_hasta":"2026-12-06T16:55:05-05:00","alerta":true}}
```

---

## 5. Despliegue

```bash
# Opcional: aplicar manualmente el esquema (el helper tambien lo verifica automaticamente)
mysql -u root natuclean < database/anomaly_blocker.sql
```

Asegurar en Apache (`httpd.conf`) que `AllowOverride All` esté activo para que `logs/.htaccess` surta efecto.

---

## 6. Verificación manual

### 6.1 Bloqueo al quinto intento fallido (`HTTP 423 Locked` + `Retry-After`)

```bash
for i in $(seq 1 6); do
  echo "=== Intento $i ==="
  curl -i -s -X POST "http://localhost/NatuClean_SeguridadGrupal/controller/c_usuarios.php?action=login" \
    -d "username=admin&password=incorrecta_$i" | grep -E "HTTP/|Retry-After|\{"
done
```

Resultado esperado: intentos 1–4 responden `HTTP/1.1 200 OK` con mensaje de credenciales incorrectas; intento 5 y 6 responden `HTTP/1.1 423 Locked` con `Retry-After: 900` (o segundos restantes).

### 6.2 Verificar que una contraseña válida también queda bloqueada durante los 15 minutos

```bash
curl -i -s -X POST "http://localhost/NatuClean_SeguridadGrupal/controller/c_usuarios.php?action=login" \
  -d "username=admin&password=password"
```

Resultado esperado: `HTTP/1.1 423 Locked`.

### 6.3 Verificar protección web de `logs/security.log`

```bash
curl -s -o /dev/null -w "%{http_code}\n" \
  "http://localhost/NatuClean_SeguridadGrupal/logs/security.log"
```

Resultado esperado: `403`.

### 6.4 Integración con Control 1 (`feat/rate-limit`)

Cuando las ramas `feat/rate-limit` y `feat/anomaly-block` se integren en `main`, `config/rate_limiter.php` puede invocar `sec_registrar_evento(SEC_EVT_RATE_LIMIT_EXCEEDED, ...)` al responder `HTTP 429`, unificando todos los eventos de seguridad en `logs/security.log`.

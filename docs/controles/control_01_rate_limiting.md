# Control 1 – Limitación de tasa (Rate Limiting)

**Responsable:** Jairo Jhoel Ramirez – Desarrollo backend
**Rama:** `feat/rate-limit`
**Riesgos que mitiga:** fuerza bruta contra el login, saturación por peticiones repetidas (DoS de capa de aplicación), uso del endpoint legado `model/m_login.php` como vector de ataque.

---

## 1. Objetivo

Limitar la cantidad de peticiones **por IP** y **por usuario** hacia:

- el inicio de sesión (`controller/c_usuarios.php?action=login`),
- los endpoints costosos (`controller/c_productos.php?action=obtener_todos` y `controller/c_reportes.php?action=reporte_ventas`),

y restringir el acceso directo por `GET` a `model/m_login.php`.

Cuando se supera el umbral, la ejecución se detiene **antes** de consultar la base de datos pesada y se responde `HTTP 429 Too Many Requests` con la cabecera `Retry-After: <segundos>`.

---

## 2. Archivos del control

| Archivo | Rol |
| --- | --- |
| `config/rate_limiter.php` | Helper de limitación de tasa (contador de ventana fija). |
| `database/rate_limits.sql` | DDL de la tabla `tbl_rate_limits`. |
| `controller/c_usuarios.php` | Límite en `action=login` (por IP y por usuario). |
| `controller/c_productos.php` | Límite en `action=obtener_todos` (por IP). |
| `controller/c_reportes.php` | Límite en `action=reporte_ventas` (por IP y por usuario). |
| `model/m_login.php` | Endpoint legado: `HTTP 403` + límite por IP. |
| `model/.htaccess` | Bloquea por HTTP el acceso directo a toda la capa de modelo. |

---

## 3. Implementación técnica

### 3.1 Algoritmo

Contador de **ventana fija** (*fixed window counter*): por cada clave `perfil:identificador` se guarda el número de peticiones y el instante de inicio de la ventana. Si la ventana venció, el contador se reinicia; si el contador supera el límite, la petición se rechaza.

### 3.2 Almacenamiento

1. **Principal — MariaDB.** Tabla ligera `tbl_rate_limits`, actualizada con un `INSERT … ON DUPLICATE KEY UPDATE` atómico (un único viaje a la base de datos, sin condición de carrera entre peticiones concurrentes). El helper la crea con `CREATE TABLE IF NOT EXISTS` si no existe.
2. **Respaldo — archivos JSON temporales.** Si MariaDB no está disponible, el contador pasa a `sys_get_temp_dir()/natuclean_rate_limit/<sha1(clave)>.json`, escrito bajo `flock()` exclusivo. Así el control sigue activo aunque la base de datos esté caída, lo que es coherente con el objetivo de disponibilidad del Tema 4.

Los contadores vencidos se eliminan de forma oportunista (1 de cada 50 peticiones) con `DELETE … WHERE ventana_inicio < UNIX_TIMESTAMP() - 3600`.

### 3.3 Umbrales configurados

Definidos en la constante `RL_PERFILES` de `config/rate_limiter.php`:

| Perfil | Ámbito | Límite | Ventana |
| --- | --- | --- | --- |
| `login_ip` | IP | 5 | 60 s |
| `login_usuario` | usuario (`username`) | 5 | 60 s |
| `catalogo_ip` | IP | 30 | 60 s |
| `reportes_ip` | IP | 5 | 60 s |
| `reportes_usuario` | `usuario_id` de sesión | 5 | 60 s |
| `legacy_login_ip` | IP | 3 | 60 s |

El doble ámbito (IP **y** usuario) cubre los dos escenarios de ataque: una sola IP probando muchas contraseñas, y muchas IPs (botnet) atacando una misma cuenta.

### 3.4 Identificación del cliente

La IP se toma de `$_SERVER['REMOTE_ADDR']` y se valida con `filter_var(..., FILTER_VALIDATE_IP)`. **No** se confía en `X-Forwarded-For`: al ser una cabecera enviada por el cliente, un atacante podría cambiarla en cada petición y evadir el límite por completo. En el laboratorio el tráfico llega directo a Apache, por lo que `REMOTE_ADDR` es la fuente correcta.

### 3.5 Respuesta al superar el umbral

```http
HTTP/1.1 429 Too Many Requests
Retry-After: 43
Content-Type: application/json; charset=utf-8
X-RateLimit-Limit: 5
X-RateLimit-Remaining: 0

{"error":"Demasiadas peticiones. Intente nuevamente mas tarde.","retry_after":43}
```

Las cabeceras `X-RateLimit-Limit` y `X-RateLimit-Remaining` se envían también en las respuestas permitidas, para que el frontend pueda avisar al usuario antes del bloqueo.

### 3.6 Endpoint legado `model/m_login.php`

El archivo recibía `username` y `password` por `GET`, dejándolos escritos en la URL y en los logs de Apache, sin límite de intentos. Ahora:

1. aplica el límite `legacy_login_ip` (3 peticiones/minuto por IP);
2. responde `HTTP 403` a todo acceso directo o por `GET`;
3. ya no ejecuta ninguna consulta de autenticación.

Además, `model/.htaccess` niega por HTTP el acceso a toda la carpeta `model/` (`Require all denied` en Apache 2.4). Los controladores no se ven afectados porque incluyen los modelos por sistema de archivos, no por HTTP.

---

## 4. Despliegue

```bash
# 1. Crear la tabla de contadores (opcional: el helper la crea sola)
mysql -u root natuclean < database/rate_limits.sql

# 2. Verificar que Apache lee los .htaccess (AllowOverride All en httpd.conf)
```

No requiere extensiones de PHP adicionales ni servicios externos (Redis, etc.): funciona con el XAMPP del proyecto tal cual.

---

## 5. Verificación manual

### 5.1 Login: HTTP 429 al sexto intento en un minuto

```bash
for i in $(seq 1 7); do
  curl -s -o /dev/null -w "intento $i -> %{http_code}\n" \
    -X POST "http://localhost/NatuClean_SeguridadGrupal/controller/c_usuarios.php?action=login" \
    -d "username=admin&password=incorrecta"
done
```

Resultado esperado: `200` en los intentos 1–5 y `429` a partir del 6.

### 5.2 Cabecera `Retry-After`

```bash
curl -s -D - -o /dev/null \
  -X POST "http://localhost/NatuClean_SeguridadGrupal/controller/c_usuarios.php?action=login" \
  -d "username=admin&password=incorrecta" | grep -i -E "HTTP/|retry-after|x-ratelimit"
```

### 5.3 Catálogo: 30 consultas por minuto

```bash
for i in $(seq 1 32); do
  curl -s -o /dev/null -w "%{http_code} " \
    "http://localhost/NatuClean_SeguridadGrupal/controller/c_productos.php?action=obtener_todos"
done; echo
```

### 5.4 Acceso directo al endpoint legado

```bash
curl -s -o /dev/null -w "%{http_code}\n" \
  "http://localhost/NatuClean_SeguridadGrupal/model/m_login.php?username=admin&password=admin"
```

Resultado esperado: `403` (o `429` si ya se superaron las 3 peticiones del minuto).

### 5.5 Estado de los contadores

```sql
SELECT clave, contador, FROM_UNIXTIME(ventana_inicio) AS ventana
FROM tbl_rate_limits ORDER BY actualizado_en DESC;
```

---

## 6. Trazabilidad

| Problema de la versión base (README §6) | Cómo lo resuelve este control |
| --- | --- |
| #1 Login sin límite de intentos ni bloqueo | `rl_aplicar("login_ip")` y `rl_aplicar("login_usuario")` → HTTP 429 + `Retry-After` al sexto intento del minuto. |
| #5 Login legado por GET (`model/m_login.php`) | HTTP 403 al acceso directo, límite por IP y `model/.htaccess` que niega la carpeta completa. |

Relación con las pruebas del Control 3 (JMeter): `tests/jmeter/prueba_A_saturacion_login.jmx` y `tests/jmeter/prueba_C_fuerza_bruta.jmx` deben pasar de HTTP 200 en todos los hilos (línea base) a HTTP 429 mayoritario con este control activo.

**Límite conocido:** la ventana fija permite una ráfaga a caballo entre dos ventanas (hasta 2× el límite en un intervalo corto). Es aceptable para el alcance del laboratorio; el Control 2 (bloqueo por patrones anómalos) cubre el caso de la fuerza bruta sostenida.

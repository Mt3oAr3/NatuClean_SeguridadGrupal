# NatuClean – Sistema de ventas de productos de limpieza naturales

Aplicación web de comercio electrónico para la venta de productos de limpieza ecológicos, con catálogo público, carrito de compras, pedidos, recargas de productos y panel administrativo con reportes en PDF.

Este repositorio es el **software de trabajo del Grupo – Tema 4: Disponibilidad, defensa ante saturación y continuidad**, de la asignatura *Seguridad Informática* (ESPOCH – FIE – Software, ciclo 2026-2S).

> **Aviso.** El sistema se ejecuta únicamente en un ambiente local o de laboratorio aislado y con datos ficticios. Las pruebas de ataque solo se dirigen contra la instancia del propio grupo (COIP, art. 234).

---

## 1. Tecnologías

| Capa | Tecnología | Versión de referencia |
| --- | --- | --- |
| Servidor web | Apache (XAMPP) | 2.4 |
| Backend | PHP *vanilla*, patrón MVC, extensión `mysqli` | 8.2 |
| Base de datos | MariaDB | 10.4 |
| Frontend | HTML5, CSS3, JavaScript (Fetch API) | — |
| Librerías cliente (CDN) | GSAP 3.12.2 + ScrollTrigger, Chart.js | — |
| Reportes PDF | FPDF | 1.82 |

La arquitectura completa (diagramas de componentes, datos y flujos) está en [`docs/01_arquitectura.md`](docs/01_arquitectura.md).

---

## 2. Requisitos previos

- **XAMPP** con PHP 8.2 y MariaDB 10.4 (Windows, Linux o macOS).
- **Git** (en Windows, Git for Windows incluye *Git Bash*, que se usará para los scripts `.sh` del proyecto).
- Navegador moderno (Chrome, Firefox o Edge).
- **FPDF 1.82**, descargable desde <http://www.fpdf.org> (sección *Downloads*). No está incluida en el repositorio.

---

## 3. Despliegue local paso a paso

### 3.1 Clonar el repositorio dentro de `htdocs`

```bash
# Windows (Git Bash)
cd /c/xampp/htdocs
# Linux
# cd /opt/lampp/htdocs

git clone https://github.com/Mt3oAr3/NatuClean_SeguridadGrupal.git
cd NatuClean_SeguridadGrupal
```

### 3.2 Configurar la identidad de Git (obligatorio para la trazabilidad)

Los commits deben poder asociarse a cada integrante en el informe:

```bash
git config user.name "Nombre Apellido"
git config user.email "correo-de-tu-cuenta-github@ejemplo.com"
```

### 3.3 Iniciar los servicios

Abrir el **XAMPP Control Panel** e iniciar **Apache** y **MySQL**.

### 3.4 Crear e importar la base de datos

**Opción A – phpMyAdmin**

1. Ir a <http://localhost/phpmyadmin>.
2. Crear la base `natuclean` con cotejamiento `utf8mb4_unicode_ci`.
3. Seleccionarla → pestaña **Importar** → elegir `database/natuclean (1).sql` → **Continuar**.

**Opción B – línea de comandos (Git Bash)**

```bash
/c/xampp/mysql/bin/mysql -u root -e "CREATE DATABASE natuclean CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"
/c/xampp/mysql/bin/mysql -u root natuclean < "database/natuclean (1).sql"
```

Verificación: deben existir 5 tablas (`tbl_categorias`, `tbl_detalles_pedido`, `tbl_pedidos`, `tbl_productos`, `tbl_usuarios`).

### 3.5 Instalar FPDF (necesaria para los reportes)

1. Descargar **FPDF 1.82** desde <http://www.fpdf.org>.
2. Descomprimirla en la **raíz del proyecto** con el nombre exacto `fpdf182/`, de modo que exista el archivo:

```
NatuClean_SeguridadGrupal/fpdf182/fpdf.php
```

Sin este paso, `controller/c_reportes.php` responde HTTP 500.

### 3.6 Revisar la conexión a la base de datos

Archivo `config/c_conexion.php` (valores por defecto de XAMPP):

```php
$conexion = mysqli_connect(hostname:'localhost', username:'root', password:'', database:'natuclean');
```

Si tu MariaDB tiene otra contraseña o puerto, ajústalo **solo en tu copia local** y no lo subas al repositorio.

### 3.7 Abrir la aplicación

| Vista | URL |
| --- | --- |
| Inicio (catálogo público) | <http://localhost/NatuClean_SeguridadGrupal/> |
| Inicio de sesión | <http://localhost/NatuClean_SeguridadGrupal/view/auth/v_login.html> |
| Registro | <http://localhost/NatuClean_SeguridadGrupal/view/auth/v_register.html> |
| Panel administrativo | <http://localhost/NatuClean_SeguridadGrupal/view/admin/v_dashboard_completo.html> |

### 3.8 Credenciales de prueba

| Usuario | Contraseña | Rol |
| --- | --- | --- |
| `admin` | `password` | Administrador |

Para un usuario con rol **cliente**, registrarse desde la vista de registro. Las contraseñas del resto de usuarios del volcado no están documentadas.

### 3.9 Verificación rápida (opcional)

```bash
BASE=http://localhost/NatuClean_SeguridadGrupal

# Catálogo público (debe devolver JSON)
curl -s "$BASE/controller/c_productos.php?action=obtener_activos" | head -c 200; echo

# Inicio de sesión del administrador
curl -s -c cookies.txt -X POST -d "username=admin&password=password" \
  "$BASE/controller/c_usuarios.php?action=login"; echo

# Sesión activa
curl -s -b cookies.txt "$BASE/controller/c_usuarios.php?action=check_session"; echo
```

---

## 4. Estructura del repositorio

```
NatuClean_SeguridadGrupal/
├── index.html                  # Página de inicio (catálogo público)
├── config/
│   └── c_conexion.php          # Conexión mysqli a MariaDB
├── controller/                 # Endpoints HTTP: c_<recurso>.php?action=<accion>
├── model/                      # Acceso a datos (consultas SQL) y generación de PDF
├── view/
│   ├── auth/                   # Login y registro
│   ├── client/                 # Catálogo, carrito, perfil, recargas, categorías
│   └── admin/                  # Panel administrativo (CRUD y reportes)
├── public/
│   ├── components/             # JS compartido (sesión, login, header/footer)
│   ├── css/                    # Hojas de estilo
│   └── img/productos/          # Imágenes subidas de productos
├── database/
│   └── natuclean (1).sql       # Volcado de la base de datos (phpMyAdmin)
└── docs/                       # Documentación técnica del trabajo grupal
```

Estructura prevista para los controles del Tema 4 (se crea durante la Fase 2):

```
src/middlewares/rateLimiter.php      # Control 1 – Limitación de tasa
src/middlewares/anomalyBlocker.php   # Control 2 – Bloqueo automático
src/utils/securityLogger.php         # Control 2 – Registro y alertas
src/components/RateLimitAlert.js     # Control 1/2 – Vista HTTP 429 y bloqueo
scripts/backup_db.sh                 # Control 4 – Respaldo automático
scripts/restore_db.sh                # Control 4 – Restauración
tests/jmeter/linea_base.jmx          # Control 3 – Prueba de carga (antes)
tests/jmeter/post_controles.jmx      # Control 3 – Prueba de carga (después)
```

---

## 5. Endpoints principales

Todas las peticiones siguen el patrón `controller/c_<recurso>.php?action=<accion>` y responden en JSON (excepto reportes, que devuelven PDF).

| Controlador | Acciones públicas | Acciones con sesión / administrador |
| --- | --- | --- |
| `c_usuarios.php` | `login`, `register`, `logout`, `check_session` | `usuario_actual`, `actualizar`, `cambiar_password`, `obtener_todos`, `obtener_por_id`, `eliminar` |
| `c_productos.php` | `obtener_todos`, `obtener_activos`, `obtener_por_categoria`, `obtener_por_id`, `buscar` | `crear`, `actualizar`, `actualizar_stock`, `eliminar`, `cambiar_estado`, `obtener_stock_bajo`, `aplicar_iva_global` |
| `c_categorias.php` | `obtener_todas`, `obtener_activas`, `obtener_por_id` | `crear`, `actualizar`, `eliminar`, `cambiar_estado` |
| `c_pedidos.php` | — | `crear`, `cancelar`, `obtener_por_usuario`, `obtener_por_id`, `obtener_todos`, `obtener_por_estado`, `actualizar_estado`, `reporte_ventas`, `estadisticas` |
| `c_reportes.php` | — | `reporte_productos`, `reporte_ventas`, `reporte_stock_bajo`, `reporte_usuarios`, `reporte_pedido` (PDF) |
| `c_recargas.php` | — | `crear`, `obtener_todas`, `obtener_por_usuario`, `cambiar_estado`, `obtener_productos_recargables` |

Endpoints de interés para el Tema 4:

- **Login:** `POST controller/c_usuarios.php?action=login` (campos `username`, `password`).
- **Endpoint costoso:** `GET controller/c_reportes.php?action=reporte_ventas&periodo=mensual&preview=1` (consultas agregadas + generación de PDF con gráficos; requiere sesión de administrador).

### 5.1 Limitación de tasa aplicada (Control 1)

Los siguientes endpoints responden `HTTP 429 Too Many Requests` con cabecera `Retry-After` al superar su umbral. Detalle completo en [`docs/controles/control_01_rate_limiting.md`](docs/controles/control_01_rate_limiting.md).

| Endpoint | Ámbito | Límite |
| --- | --- | --- |
| `c_usuarios.php?action=login` | IP y `username` | 5 / minuto |
| `c_productos.php?action=obtener_todos` | IP | 30 / minuto |
| `c_reportes.php?action=reporte_ventas` | IP y `usuario_id` | 5 / minuto |
| `model/m_login.php` (legado) | IP | 3 / minuto, y `HTTP 403` al acceso directo |

---

## 6. Problemas conocidos de la versión base (`v1.0-vulnerable`)

Estado verificado sobre el código actual antes de aplicar controles. Sirve de insumo para el modelo STRIDE y la matriz de riesgos.

| # | Problema | Ubicación | Efecto |
| --- | --- | --- | --- |
| 1 | ~~Login sin límite de intentos ni bloqueo~~ **(mitigado — Control 1)** | `controller/c_usuarios.php` (`procesarLogin`) | 30 intentos fallidos consecutivos respondían HTTP 200. Ahora el sexto intento del minuto recibe HTTP 429 + `Retry-After`. |
| 2 | Falta la tabla `tbl_recargas` en el volcado | `database/natuclean (1).sql` | El módulo de recargas no funciona en una instalación limpia. |
| 3 | Clase `Conexion` inexistente | `model/m_recargas.php`, línea 8 | *Fatal error* en todas las acciones de `c_recargas.php`. |
| 4 | Librería FPDF no incluida | `model/m_reportes.php`, línea 2 | Reportes con HTTP 500 si no se sigue el paso 3.5. |
| 5 | ~~Login legado por GET~~ **(mitigado — Control 1)** | `model/m_login.php` | Exponía credenciales en la URL y en los logs de Apache. Ahora responde HTTP 403 al acceso directo y `model/.htaccess` niega la carpeta completa. |
| 6 | Conexión como `root` sin contraseña | `config/c_conexion.php` | Privilegios excesivos; no apto para los scripts de respaldo. |
| 7 | `c_carrito.php` apunta a tablas inexistentes (`carrito`, `productos`, `categorias`) | `model/m_carrito.php` | Sin efecto en la interfaz: el carrito real vive en `localStorage` del navegador. |
| 8 | Datos semilla con correos con formato real | `database/natuclean (1).sql` | Deben reemplazarse por datos ficticios (requisito de la guía). |

---

## 7. Flujo de trabajo del grupo

### 7.1 Formato obligatorio de commits

```
[Control X - Rol] Descripción breve del cambio
```

Ejemplos:

```
[Control 1 - RateLimit] Agrega HTTP 429 y Retry-After en /login
[Control 2 - Monitoreo] Implementa bloqueo por fuerza bruta y logger
[Control 4 - Respaldos] Agrega script pg_dump/mysqldump y restauracion
[Control 0 - Coordinador] Agrega README y documento de arquitectura
```

| Control | Contenido |
| --- | --- |
| 0 | Coordinación, documentación y limpieza previa |
| 1 | Limitación de tasa por IP y por usuario (HTTP 429 + `Retry-After`) |
| 2 | Bloqueo automático ante patrones anómalos, monitoreo y alertas |
| 3 | Pruebas de carga con JMeter (línea base y con controles) |
| 4 | Respaldos automáticos y restauración probada |
| 5 | Plan de contingencia |

### 7.2 Antes de modificar código

La versión vulnerable se conserva con la etiqueta `v1.0-vulnerable` para repetir los mismos ataques en la Fase 3:

```bash
git fetch --tags
git checkout v1.0-vulnerable   # volver a la versión vulnerable
git checkout main            # regresar a la versión actual
```

---

## 8. Equipo y roles

| Integrante | Rol | Entregables en el repositorio |
| --- | --- | --- |
| Alejandro Rivadeneira | Coordinador / Auditor | `README.md`, `docs/01_arquitectura.md` |
| Andrea Monserrath Vinueza | Auditora de riesgos | `docs/02_stride_riesgos.md`, `docs/diagramas/stride.drawio` |
| Mateo Alexander Arévalo | Pentester (Fases 1 y 3) | `tests/jmeter/linea_base.jmx`, `tests/jmeter/post_controles.jmx` |
| Jairo Jhoel Ramirez | Desarrollo backend (rate limiting) | `config/rate_limiter.php`, `database/rate_limits.sql`, `docs/controles/control_01_rate_limiting.md` |
| Kevin Bryan Parra | Desarrollo backend (bloqueo y monitoreo) | `src/middlewares/anomalyBlocker.*`, `src/utils/securityLogger.*` |
| Emily Anahi Zurita | Desarrollo frontend | `src/components/RateLimitAlert.*`, vistas de login/estado |
| Victor Hugo Benavides | Infraestructura y continuidad (BD) | `scripts/backup_db.sh`, `scripts/restore_db.sh`, `docs/04_plan_contingencia.md` |
| Brandon Mateo Acurio | QA / evidencias | `docs/03_metricas_comparativas.md` |
| Kevin Paul Samaniego | Responsable normativo | `docs/05_matriz_trazabilidad.md` |

---

## 9. Licencia y uso

Proyecto académico sin fines comerciales. Uso exclusivo en el contexto de la asignatura Seguridad Informática – ESPOCH.

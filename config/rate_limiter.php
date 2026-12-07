<?php
/**
 * Control 1 - Limitacion de tasa (Rate Limiting)
 * Rol: Desarrollo backend - Jairo Jhoel Ramirez
 *
 * Helper de limitacion de peticiones por IP y por usuario.
 *
 * Estrategia: contador de ventana fija (fixed window counter).
 * Almacenamiento principal: tabla ligera `tbl_rate_limits` en MariaDB.
 * Almacenamiento de respaldo: archivos JSON temporales, usados cuando la
 * base de datos no esta disponible, de modo que el control siga activo
 * aunque MariaDB este caida (requisito de disponibilidad del Tema 4).
 *
 * Al superarse el umbral se detiene la ejecucion ANTES de llegar a las
 * consultas pesadas y se responde HTTP 429 con cabecera `Retry-After`.
 */

// ---------------------------------------------------------------------------
// Configuracion de umbrales: [limite de peticiones, ventana en segundos]
// ---------------------------------------------------------------------------
const RL_PERFILES = [
    // Login: 5 intentos por minuto (por IP y por usuario)
    'login_ip'        => ['limite' => 5,  'ventana' => 60],
    'login_usuario'   => ['limite' => 5,  'ventana' => 60],
    // Catalogo de productos: 30 consultas por minuto por IP
    'catalogo_ip'     => ['limite' => 30, 'ventana' => 60],
    // Reportes (endpoint costoso: agregados + PDF): 5 por minuto
    'reportes_ip'     => ['limite' => 5,  'ventana' => 60],
    'reportes_usuario'=> ['limite' => 5,  'ventana' => 60],
    // Endpoint legado m_login.php
    'legacy_login_ip' => ['limite' => 3,  'ventana' => 60],
];

// ---------------------------------------------------------------------------
// Utilidades
// ---------------------------------------------------------------------------

/**
 * Obtiene la IP del cliente. En laboratorio el trafico es directo, por lo que
 * NO se confia en X-Forwarded-For (seria falsificable y permitiria evadir
 * el limite enviando una IP distinta en cada peticion).
 */
function rl_ip_cliente(): string {
    $ip = $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
    return filter_var($ip, FILTER_VALIDATE_IP) ? $ip : '0.0.0.0';
}

/** Construye la clave de conteo: ambito + identificador. */
function rl_clave(string $ambito, string $identificador): string {
    return substr($ambito . ':' . strtolower(trim($identificador)), 0, 190);
}

/** Devuelve la conexion mysqli disponible, o null si no hay. */
function rl_conexion() {
    if (isset($GLOBALS['conexion']) && $GLOBALS['conexion'] instanceof mysqli) {
        return $GLOBALS['conexion'];
    }
    return null;
}

/** Crea la tabla de contadores si aun no existe (idempotente). */
function rl_asegurar_tabla(mysqli $conexion): bool {
    $sql = "CREATE TABLE IF NOT EXISTS tbl_rate_limits (
                clave           VARCHAR(190) NOT NULL PRIMARY KEY,
                contador        INT UNSIGNED NOT NULL DEFAULT 0,
                ventana_inicio  INT UNSIGNED NOT NULL,
                actualizado_en  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
                                ON UPDATE CURRENT_TIMESTAMP
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4";
    return @$conexion->query($sql) !== false;
}

// ---------------------------------------------------------------------------
// Backend 1: MariaDB
// ---------------------------------------------------------------------------

/**
 * Registra una peticion en la tabla y devuelve el estado de la ventana.
 * @return array{contador:int,ventana_inicio:int}|null null si falla la BD.
 */
function rl_registrar_db(string $clave, int $ventana): ?array {
    $conexion = rl_conexion();
    if ($conexion === null || !rl_asegurar_tabla($conexion)) {
        return null;
    }

    $ahora = time();

    // UPSERT atomico: si la ventana vigente expiro, se reinicia el contador.
    $sql = "INSERT INTO tbl_rate_limits (clave, contador, ventana_inicio)
            VALUES (?, 1, ?)
            ON DUPLICATE KEY UPDATE
                contador = IF(ventana_inicio + ? <= ?, 1, contador + 1),
                ventana_inicio = IF(ventana_inicio + ? <= ?, ?, ventana_inicio)";
    $stmt = @$conexion->prepare($sql);
    if (!$stmt) {
        return null;
    }
    $stmt->bind_param('siiiiii', $clave, $ahora, $ventana, $ahora, $ventana, $ahora, $ahora);
    if (!@$stmt->execute()) {
        $stmt->close();
        return null;
    }
    $stmt->close();

    $stmt = @$conexion->prepare("SELECT contador, ventana_inicio FROM tbl_rate_limits WHERE clave = ?");
    if (!$stmt) {
        return null;
    }
    $stmt->bind_param('s', $clave);
    if (!@$stmt->execute()) {
        $stmt->close();
        return null;
    }
    $stmt->bind_result($contador, $ventana_inicio);
    $encontrado = $stmt->fetch();
    $stmt->close();

    if (!$encontrado) {
        return null;
    }

    // Limpieza oportunista de contadores vencidos (1 de cada 50 peticiones).
    if (random_int(1, 50) === 1) {
        $limite_viejo = $ahora - 3600;
        @$conexion->query("DELETE FROM tbl_rate_limits WHERE ventana_inicio < $limite_viejo");
    }

    return ['contador' => (int)$contador, 'ventana_inicio' => (int)$ventana_inicio];
}

// ---------------------------------------------------------------------------
// Backend 2: archivos JSON temporales (respaldo)
// ---------------------------------------------------------------------------

function rl_directorio_archivos(): string {
    $dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'natuclean_rate_limit';
    if (!is_dir($dir)) {
        @mkdir($dir, 0700, true);
    }
    return $dir;
}

/** @return array{contador:int,ventana_inicio:int} */
function rl_registrar_archivo(string $clave, int $ventana): array {
    $ahora   = time();
    $archivo = rl_directorio_archivos() . DIRECTORY_SEPARATOR . sha1($clave) . '.json';

    $fh = @fopen($archivo, 'c+');
    if ($fh === false) {
        // Sin almacenamiento no se puede contar: se deja pasar la peticion.
        return ['contador' => 1, 'ventana_inicio' => $ahora];
    }

    @flock($fh, LOCK_EX);
    $contenido = stream_get_contents($fh);
    $estado    = json_decode($contenido ?: '', true);

    if (!is_array($estado) || !isset($estado['ventana_inicio'], $estado['contador'])
        || ($estado['ventana_inicio'] + $ventana) <= $ahora) {
        $estado = ['contador' => 1, 'ventana_inicio' => $ahora];
    } else {
        $estado['contador'] = (int)$estado['contador'] + 1;
    }

    ftruncate($fh, 0);
    rewind($fh);
    fwrite($fh, json_encode($estado));
    fflush($fh);
    @flock($fh, LOCK_UN);
    fclose($fh);

    return ['contador' => (int)$estado['contador'], 'ventana_inicio' => (int)$estado['ventana_inicio']];
}

// ---------------------------------------------------------------------------
// API publica
// ---------------------------------------------------------------------------

/**
 * Cuenta una peticion y devuelve el veredicto, sin cortar la ejecucion.
 *
 * @return array{permitido:bool,restantes:int,retry_after:int,limite:int}
 */
function rl_verificar(string $perfil, string $identificador): array {
    $config  = RL_PERFILES[$perfil] ?? ['limite' => 30, 'ventana' => 60];
    $limite  = (int)$config['limite'];
    $ventana = (int)$config['ventana'];
    $clave   = rl_clave($perfil, $identificador);

    $estado = rl_registrar_db($clave, $ventana);
    if ($estado === null) {
        $estado = rl_registrar_archivo($clave, $ventana);
    }

    $restantes   = max(0, $limite - $estado['contador']);
    $retry_after = max(1, ($estado['ventana_inicio'] + $ventana) - time());

    return [
        'permitido'   => $estado['contador'] <= $limite,
        'restantes'   => $restantes,
        'retry_after' => $retry_after,
        'limite'      => $limite,
    ];
}

/**
 * Aplica el limite. Si se supera el umbral responde HTTP 429 con
 * `Retry-After` y termina la ejecucion antes de tocar la BD pesada.
 */
function rl_aplicar(string $perfil, string $identificador): void {
    $estado = rl_verificar($perfil, $identificador);

    if (!headers_sent()) {
        header('X-RateLimit-Limit: ' . $estado['limite']);
        header('X-RateLimit-Remaining: ' . $estado['restantes']);
    }

    if ($estado['permitido']) {
        return;
    }

    if (!headers_sent()) {
        http_response_code(429);
        header('Retry-After: ' . $estado['retry_after']);
        header('Content-Type: application/json; charset=utf-8');
    }

    echo json_encode([
        'error'       => 'Demasiadas peticiones. Intente nuevamente mas tarde.',
        'retry_after' => $estado['retry_after'],
    ]);
    exit;
}

/** Atajo: limita por IP del cliente. */
function rl_aplicar_ip(string $perfil): void {
    rl_aplicar($perfil, rl_ip_cliente());
}

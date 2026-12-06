<?php
/**
 * Control 2 - Bloqueo por Anomalias y Monitoreo
 * Rol: Desarrollo backend - Kevin Bryan Parra
 *
 * Registrador estructurado de eventos de seguridad en `logs/security.log`
 * (formato JSON Lines / NDJSON) con proteccion contra acceso web (.htaccess)
 * y sanitizacion contra inyeccion de saltos de linea en logs.
 *
 * Mitiga el riesgo R04 (Repudio por falta de logs) de la matriz STRIDE y
 * respalda la trazabilidad requerida por ISO/IEC 27002:2022 (8.16),
 * NIST SP 800-53 (SI-4, AC-7) y NCI CGE (410-14, 410-05).
 */

if (!defined('SEC_LOG_DIR')) {
    define('SEC_LOG_DIR', dirname(__DIR__) . DIRECTORY_SEPARATOR . 'logs');
}
if (!defined('SEC_LOG_FILE')) {
    define('SEC_LOG_FILE', SEC_LOG_DIR . DIRECTORY_SEPARATOR . 'security.log');
}

// Tipos de evento estandarizados para el monitoreo del sistema
const SEC_EVT_LOGIN_FAIL          = 'LOGIN_FAIL';
const SEC_EVT_LOGIN_SUCCESS       = 'LOGIN_SUCCESS';
const SEC_EVT_ACCOUNT_LOCKED      = 'ACCOUNT_LOCKED';
const SEC_EVT_ACCOUNT_UNLOCKED    = 'ACCOUNT_UNLOCKED';
const SEC_EVT_RATE_LIMIT_EXCEEDED = 'RATE_LIMIT_EXCEEDED';
const SEC_EVT_ANOMALY_ALERT       = 'ANOMALY_ALERT';
const SEC_EVT_REGISTER_ANOMALY    = 'REGISTER_ANOMALY';

/**
 * Obtiene la IP de origen del cliente desde REMOTE_ADDR validada.
 * No confia en X-Forwarded-For para evitar falsificacion de IP en los logs.
 */
function sec_ip_cliente(): string {
    $ip = $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
    return filter_var($ip, FILTER_VALIDATE_IP) ? $ip : '0.0.0.0';
}

/**
 * Elimina caracteres de control (\r, \n, \0, etc.) para evitar Log Injection.
 */
function sec_limpiar_texto(string $valor, int $max_len = 255): string {
    $limpio = preg_replace('/[\x00-\x1F\x7F]/u', ' ', $valor);
    if ($limpio === null) {
        $limpio = preg_replace('/[\x00-\x1F\x7F]/', ' ', $valor);
    }
    $limpio = trim((string)$limpio);
    if (strlen($limpio) > $max_len) {
        $limpio = substr($limpio, 0, $max_len);
    }
    return $limpio;
}

/**
 * Devuelve el metodo HTTP y el endpoint solicitado.
 */
function sec_endpoint_actual(): string {
    $metodo = $_SERVER['REQUEST_METHOD'] ?? 'CLI';
    $uri    = $_SERVER['REQUEST_URI'] ?? ($_SERVER['SCRIPT_NAME'] ?? 'cli');
    return sec_limpiar_texto($metodo . ' ' . $uri, 300);
}

/**
 * Devuelve la fecha/hora actual en formato ISO-8601 (zona horaria Ecuador).
 */
function sec_timestamp_iso(): string {
    try {
        $tz = new DateTimeZone('America/Guayaquil');
        return (new DateTimeImmutable('now', $tz))->format('c');
    } catch (Throwable $e) {
        return date('c');
    }
}

/**
 * Asegura que exista el directorio `logs/` y su archivo `.htaccess` de proteccion.
 */
function sec_asegurar_directorio_logs(): bool {
    if (!is_dir(SEC_LOG_DIR)) {
        if (!@mkdir(SEC_LOG_DIR, 0750, true) && !is_dir(SEC_LOG_DIR)) {
            return false;
        }
    }

    $htaccess = SEC_LOG_DIR . DIRECTORY_SEPARATOR . '.htaccess';
    if (!file_exists($htaccess)) {
        $reglas = "<IfModule mod_authz_core.c>\n    Require all denied\n</IfModule>\n"
                . "<IfModule !mod_authz_core.c>\n    Order allow,deny\n    Deny from all\n</IfModule>\n";
        @file_put_contents($htaccess, $reglas, LOCK_EX);
    }

    return is_writable(SEC_LOG_DIR);
}

/**
 * Registra un evento de seguridad estructurado en `logs/security.log`.
 *
 * @param string      $tipo_evento Uno de SEC_EVT_* (ej. LOGIN_FAIL, ACCOUNT_LOCKED, RATE_LIMIT_EXCEEDED).
 * @param string      $usuario     Nombre de usuario intentado o actor.
 * @param array       $detalles    Datos adicionales (intentos, retry_after, motivo, etc.).
 * @param string      $severidad   INFO | WARNING | ALERT | CRITICAL.
 * @param string|null $endpoint    Endpoint personalizado (opcional).
 */
function sec_registrar_evento(
    string $tipo_evento,
    string $usuario = '',
    array $detalles = [],
    string $severidad = 'WARNING',
    ?string $endpoint = null
): bool {
    if (!sec_asegurar_directorio_logs()) {
        return false;
    }

    $entrada = [
        'timestamp'  => sec_timestamp_iso(),
        'severity'   => strtoupper(sec_limpiar_texto($severidad, 20)),
        'event'      => strtoupper(sec_limpiar_texto($tipo_evento, 60)),
        'ip'         => sec_ip_cliente(),
        'username'   => $usuario !== '' ? sec_limpiar_texto($usuario, 100) : '-',
        'endpoint'   => $endpoint !== null ? sec_limpiar_texto($endpoint, 300) : sec_endpoint_actual(),
        'user_agent' => sec_limpiar_texto($_SERVER['HTTP_USER_AGENT'] ?? 'desconocido', 200),
        'details'    => $detalles,
    ];

    $linea = json_encode($entrada, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    if ($linea === false) {
        return false;
    }

    return @file_put_contents(SEC_LOG_FILE, $linea . PHP_EOL, FILE_APPEND | LOCK_EX) !== false;
}

/**
 * Registra una alerta de seguridad de alta prioridad en `logs/security.log`.
 */
function sec_registrar_alerta(
    string $tipo_evento,
    string $usuario = '',
    array $detalles = [],
    ?string $endpoint = null
): bool {
    $detalles['alerta'] = true;
    return sec_registrar_evento($tipo_evento, $usuario, $detalles, 'ALERT', $endpoint);
}

/**
 * Lee los ultimos eventos del log de seguridad (orden mas reciente primero).
 * Util para auditoria y endpoints administrativos autenticados.
 *
 * @return array<int, array<string, mixed>>
 */
function sec_leer_eventos(int $limite = 100, ?string $filtro_evento = null): array {
    if (!file_exists(SEC_LOG_FILE) || !is_readable(SEC_LOG_FILE)) {
        return [];
    }

    $lineas = @file(SEC_LOG_FILE, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    if (!is_array($lineas)) {
        return [];
    }

    $eventos = [];
    for ($i = count($lineas) - 1; $i >= 0; $i--) {
        $decodificado = json_decode($lineas[$i], true);
        if (!is_array($decodificado)) {
            continue;
        }
        if ($filtro_evento !== null && ($decodificado['event'] ?? '') !== strtoupper($filtro_evento)) {
            continue;
        }
        $eventos[] = $decodificado;
        if (count($eventos) >= $limite) {
            break;
        }
    }

    return $eventos;
}

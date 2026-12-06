<?php
/**
 * Control 2 - Bloqueo por Anomalias y Monitoreo
 * Rol: Desarrollo backend - Kevin Bryan Parra
 *
 * Contabiliza intentos fallidos consecutivos de inicio de sesion en
 * `tbl_usuarios` (y en `tbl_bloqueos_anomalia` para IP y usuarios no
 * registrados). Al alcanzar el umbral (5 fallos consecutivos por cuenta o
 * 10 fallos por IP), bloquea temporalmente por 15 minutos (900 s),
 * devuelve HTTP 423 Locked con cabecera `Retry-After` y registra una alerta
 * estructurada en `logs/security.log`.
 *
 * Incluye respaldo automatico en archivos JSON temporales si MariaDB no
 * esta disponible, manteniendo la disponibilidad y proteccion del servicio.
 */

include_once(__DIR__ . '/security_logger.php');

// ---------------------------------------------------------------------------
// Configuracion de umbrales de bloqueo por anomalias
// ---------------------------------------------------------------------------
const AB_MAX_INTENTOS_USUARIO = 5;    // Fallos consecutivos por cuenta
const AB_BLOQUEO_USUARIO_SEG  = 900;  // 15 minutos (900 segundos)
const AB_MAX_INTENTOS_IP      = 10;   // Fallos consecutivos desde la misma IP
const AB_BLOQUEO_IP_SEG       = 900;  // 15 minutos (900 segundos)
const AB_VENTANA_IP_SEG       = 900;  // Ventana de acumulacion por IP

// ---------------------------------------------------------------------------
// Conexion y aseguramiento idempotente de esquema
// ---------------------------------------------------------------------------

/**
 * Obtiene la conexion mysqli activa o null si no esta disponible.
 */
function ab_conexion(?mysqli $conexion = null): ?mysqli {
    if ($conexion instanceof mysqli) {
        return $conexion;
    }
    if (isset($GLOBALS['conexion']) && $GLOBALS['conexion'] instanceof mysqli) {
        return $GLOBALS['conexion'];
    }
    return null;
}

/**
 * Garantiza que `tbl_usuarios` tenga las columnas de bloqueo y que exista
 * `tbl_bloqueos_anomalia`. Se ejecuta como maximo una vez por peticion.
 */
function ab_asegurar_esquema(?mysqli $conexion): bool {
    static $verificado = false;
    if ($conexion === null) {
        return false;
    }
    if ($verificado) {
        return true;
    }

    // Verificar columnas en tbl_usuarios de forma compatible con MariaDB y MySQL
    $colCheck = @$conexion->query("SHOW COLUMNS FROM tbl_usuarios LIKE 'intentos_fallidos'");
    if ($colCheck === false) {
        return false;
    }
    if ($colCheck->num_rows === 0) {
        $sqlAlter = "ALTER TABLE tbl_usuarios
            ADD COLUMN intentos_fallidos INT UNSIGNED NOT NULL DEFAULT 0,
            ADD COLUMN bloqueado_hasta INT UNSIGNED DEFAULT NULL,
            ADD COLUMN ultimo_intento_fallido INT UNSIGNED DEFAULT NULL";
        if (@$conexion->query($sqlAlter) === false) {
            return false;
        }
    }

    $sqlTabla = "CREATE TABLE IF NOT EXISTS tbl_bloqueos_anomalia (
        clave           VARCHAR(190) NOT NULL PRIMARY KEY,
        intentos        INT UNSIGNED NOT NULL DEFAULT 0,
        bloqueado_hasta INT UNSIGNED DEFAULT NULL,
        ultimo_intento  INT UNSIGNED NOT NULL,
        actualizado_en  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        KEY idx_bloqueado_hasta (bloqueado_hasta)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4";

    if (@$conexion->query($sqlTabla) === false) {
        return false;
    }

    $verificado = true;
    return true;
}

// ---------------------------------------------------------------------------
// Respaldo en archivos JSON (cuando MariaDB no responde)
// ---------------------------------------------------------------------------

function ab_directorio_respaldo(): string {
    $dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'natuclean_anomaly_block';
    if (!is_dir($dir)) {
        @mkdir($dir, 0700, true);
    }
    return $dir;
}

function ab_archivo_clave(string $clave): string {
    return ab_directorio_respaldo() . DIRECTORY_SEPARATOR . sha1($clave) . '.json';
}

/** @return array{intentos:int,bloqueado_hasta:?int,ultimo_intento:int} */
function ab_leer_archivo(string $clave): array {
    $archivo = ab_archivo_clave($clave);
    if (!file_exists($archivo)) {
        return ['intentos' => 0, 'bloqueado_hasta' => null, 'ultimo_intento' => 0];
    }
    $raw  = @file_get_contents($archivo);
    $data = json_decode($raw ?: '', true);
    if (!is_array($data)) {
        return ['intentos' => 0, 'bloqueado_hasta' => null, 'ultimo_intento' => 0];
    }
    return [
        'intentos'        => (int)($data['intentos'] ?? 0),
        'bloqueado_hasta' => isset($data['bloqueado_hasta']) ? (int)$data['bloqueado_hasta'] : null,
        'ultimo_intento'  => (int)($data['ultimo_intento'] ?? 0),
    ];
}

function ab_guardar_archivo(string $clave, array $estado): void {
    $archivo = ab_archivo_clave($clave);
    $fh      = @fopen($archivo, 'c+');
    if ($fh === false) {
        return;
    }
    @flock($fh, LOCK_EX);
    ftruncate($fh, 0);
    rewind($fh);
    fwrite($fh, json_encode($estado));
    fflush($fh);
    @flock($fh, LOCK_UN);
    fclose($fh);
}

// ---------------------------------------------------------------------------
// Operaciones sobre tabla auxiliar `tbl_bloqueos_anomalia`
// ---------------------------------------------------------------------------

function ab_clave_entidad(string $ambito, string $valor): string {
    return substr($ambito . ':' . strtolower(trim($valor)), 0, 190);
}

/** @return array{intentos:int,bloqueado_hasta:?int,ultimo_intento:int}|null */
function ab_obtener_anomalia_db(mysqli $conexion, string $clave): ?array {
    $stmt = @$conexion->prepare(
        "SELECT intentos, bloqueado_hasta, ultimo_intento FROM tbl_bloqueos_anomalia WHERE clave = ?"
    );
    if (!$stmt) {
        return null;
    }
    $stmt->bind_param('s', $clave);
    if (!@$stmt->execute()) {
        $stmt->close();
        return null;
    }
    $stmt->bind_result($intentos, $bloqueado_hasta, $ultimo_intento);
    $existe = $stmt->fetch();
    $stmt->close();

    if (!$existe) {
        return ['intentos' => 0, 'bloqueado_hasta' => null, 'ultimo_intento' => 0];
    }
    return [
        'intentos'        => (int)$intentos,
        'bloqueado_hasta' => $bloqueado_hasta !== null ? (int)$bloqueado_hasta : null,
        'ultimo_intento'  => (int)$ultimo_intento,
    ];
}

function ab_guardar_anomalia_db(mysqli $conexion, string $clave, int $intentos, ?int $bloqueado_hasta, int $ultimo_intento): bool {
    $sql = "INSERT INTO tbl_bloqueos_anomalia (clave, intentos, bloqueado_hasta, ultimo_intento)
            VALUES (?, ?, NULLIF(?, 0), ?)
            ON DUPLICATE KEY UPDATE
                intentos = VALUES(intentos),
                bloqueado_hasta = VALUES(bloqueado_hasta),
                ultimo_intento = VALUES(ultimo_intento)";
    $stmt = @$conexion->prepare($sql);
    if (!$stmt) {
        return false;
    }
    $bloqueoVal = $bloqueado_hasta ?? 0;
    $stmt->bind_param('siii', $clave, $intentos, $bloqueoVal, $ultimo_intento);
    $ok = @$stmt->execute();
    $stmt->close();
    return $ok;
}

function ab_limpiar_anomalia(?mysqli $conexion, string $clave): void {
    if ($conexion !== null && ab_asegurar_esquema($conexion)) {
        $stmt = @$conexion->prepare("DELETE FROM tbl_bloqueos_anomalia WHERE clave = ?");
        if ($stmt) {
            $stmt->bind_param('s', $clave);
            @$stmt->execute();
            $stmt->close();
        }
    }
    $archivo = ab_archivo_clave($clave);
    if (file_exists($archivo)) {
        @unlink($archivo);
    }
}

// ---------------------------------------------------------------------------
// API publica del Control 2
// ---------------------------------------------------------------------------

/**
 * Verifica si una cuenta o la IP origen se encuentra bloqueada actualmente.
 * Si un bloqueo previo ya expiro, lo limpia automaticamente.
 *
 * @return array{bloqueado:bool,motivo:?string,retry_after:int,bloqueado_hasta:?int}
 */
function ab_verificar_bloqueo(?mysqli $conexion, string $username): array {
    $conexion = ab_conexion($conexion);
    $ahora    = time();
    $ip       = sec_ip_cliente();
    $claveIp  = ab_clave_entidad('ip', $ip);
    $claveUsr = ab_clave_entidad('user', $username);

    $dbLista = ($conexion !== null && ab_asegurar_esquema($conexion));

    // 1. Verificar bloqueo por anomalia de IP
    $estadoIp = $dbLista ? ab_obtener_anomalia_db($conexion, $claveIp) : ab_leer_archivo($claveIp);
    if ($estadoIp !== null && $estadoIp['bloqueado_hasta'] !== null) {
        if ($estadoIp['bloqueado_hasta'] > $ahora) {
            return [
                'bloqueado'       => true,
                'motivo'          => 'ip',
                'retry_after'     => max(1, $estadoIp['bloqueado_hasta'] - $ahora),
                'bloqueado_hasta' => $estadoIp['bloqueado_hasta'],
            ];
        }
        // Bloqueo de IP expirado: reiniciar contador
        ab_limpiar_anomalia($conexion, $claveIp);
    }

    if (trim($username) === '') {
        return ['bloqueado' => false, 'motivo' => null, 'retry_after' => 0, 'bloqueado_hasta' => null];
    }

    // 2. Verificar bloqueo de la cuenta en `tbl_usuarios`
    if ($dbLista) {
        $stmt = @$conexion->prepare(
            "SELECT id, intentos_fallidos, bloqueado_hasta FROM tbl_usuarios WHERE username = ? LIMIT 1"
        );
        if ($stmt) {
            $stmt->bind_param('s', $username);
            if (@$stmt->execute()) {
                $stmt->bind_result($uid, $intentos, $bloqueadoHasta);
                $encontrado = $stmt->fetch();
                $stmt->close();

                if ($encontrado) {
                    if ($bloqueadoHasta !== null && (int)$bloqueadoHasta > $ahora) {
                        return [
                            'bloqueado'       => true,
                            'motivo'          => 'cuenta',
                            'retry_after'     => max(1, (int)$bloqueadoHasta - $ahora),
                            'bloqueado_hasta' => (int)$bloqueadoHasta,
                        ];
                    }
                    if ($bloqueadoHasta !== null && (int)$bloqueadoHasta <= $ahora) {
                        // Bloqueo expirado: restablecer en tbl_usuarios
                        $upd = @$conexion->prepare(
                            "UPDATE tbl_usuarios SET intentos_fallidos = 0, bloqueado_hasta = NULL WHERE id = ?"
                        );
                        if ($upd) {
                            $upd->bind_param('i', $uid);
                            @$upd->execute();
                            $upd->close();
                        }
                    }
                    return ['bloqueado' => false, 'motivo' => null, 'retry_after' => 0, 'bloqueado_hasta' => null];
                }
            } else {
                $stmt->close();
            }
        }
    }

    // 3. Para usuarios no registrados (o sin BD), verificar `tbl_bloqueos_anomalia` / archivo
    $estadoUsr = $dbLista ? ab_obtener_anomalia_db($conexion, $claveUsr) : ab_leer_archivo($claveUsr);
    if ($estadoUsr !== null && $estadoUsr['bloqueado_hasta'] !== null) {
        if ($estadoUsr['bloqueado_hasta'] > $ahora) {
            return [
                'bloqueado'       => true,
                'motivo'          => 'cuenta',
                'retry_after'     => max(1, $estadoUsr['bloqueado_hasta'] - $ahora),
                'bloqueado_hasta' => $estadoUsr['bloqueado_hasta'],
            ];
        }
        ab_limpiar_anomalia($conexion, $claveUsr);
    }

    return ['bloqueado' => false, 'motivo' => null, 'retry_after' => 0, 'bloqueado_hasta' => null];
}

/**
 * Registra un intento fallido consecutivo de autenticacion, actualiza contadores
 * en `tbl_usuarios` / `tbl_bloqueos_anomalia`, emite `LOGIN_FAIL` en el log y,
 * si se alcanza el umbral, activa el bloqueo de 15 minutos y genera la alerta
 * `ACCOUNT_LOCKED` (o `ANOMALY_ALERT`).
 *
 * @return array{bloqueado:bool,intentos:int,max_intentos:int,restantes:int,retry_after:int,motivo:?string}
 */
function ab_registrar_fallo(?mysqli $conexion, string $username, string $razon = 'credenciales_invalidas'): array {
    $conexion = ab_conexion($conexion);
    $ahora    = time();
    $ip       = sec_ip_cliente();
    $claveIp  = ab_clave_entidad('ip', $ip);
    $claveUsr = ab_clave_entidad('user', $username);
    $dbLista  = ($conexion !== null && ab_asegurar_esquema($conexion));

    $intentosCuenta  = 0;
    $bloqueadoCuenta = false;
    $retryCuenta     = 0;
    $usuarioEnTabla  = false;

    // 1. Contabilizar fallo en `tbl_usuarios` si la cuenta existe
    if ($dbLista && trim($username) !== '') {
        $stmt = @$conexion->prepare(
            "SELECT id, intentos_fallidos, bloqueado_hasta FROM tbl_usuarios WHERE username = ? LIMIT 1"
        );
        if ($stmt) {
            $stmt->bind_param('s', $username);
            if (@$stmt->execute()) {
                $stmt->bind_result($uid, $prevIntentos, $prevBloqueo);
                if ($stmt->fetch()) {
                    $usuarioEnTabla = true;
                }
            }
            $stmt->close();

            if ($usuarioEnTabla) {
                $intentosBase   = ($prevBloqueo !== null && (int)$prevBloqueo <= $ahora) ? 0 : (int)$prevIntentos;
                $intentosCuenta = $intentosBase + 1;
                $nuevoBloqueo   = null;

                if ($intentosCuenta >= AB_MAX_INTENTOS_USUARIO) {
                    $nuevoBloqueo    = $ahora + AB_BLOQUEO_USUARIO_SEG;
                    $bloqueadoCuenta = true;
                    $retryCuenta     = AB_BLOQUEO_USUARIO_SEG;
                }

                $upd = @$conexion->prepare(
                    "UPDATE tbl_usuarios SET intentos_fallidos = ?, bloqueado_hasta = NULLIF(?, 0), ultimo_intento_fallido = ? WHERE id = ?"
                );
                if ($upd) {
                    $bloqueoVal = $nuevoBloqueo ?? 0;
                    $upd->bind_param('iiii', $intentosCuenta, $bloqueoVal, $ahora, $uid);
                    @$upd->execute();
                    $upd->close();
                }
            }
        }
    }

    // 2. Si no existe en `tbl_usuarios` (o BD caida), contabilizar por clave user:<username>
    if (!$usuarioEnTabla && trim($username) !== '') {
        $estadoUsr = $dbLista ? ab_obtener_anomalia_db($conexion, $claveUsr) : ab_leer_archivo($claveUsr);
        if ($estadoUsr === null) {
            $estadoUsr = ['intentos' => 0, 'bloqueado_hasta' => null, 'ultimo_intento' => 0];
        }
        $base = ($estadoUsr['bloqueado_hasta'] !== null && $estadoUsr['bloqueado_hasta'] <= $ahora)
            ? 0
            : $estadoUsr['intentos'];
        $intentosCuenta = $base + 1;
        $nuevoBloqueo   = null;

        if ($intentosCuenta >= AB_MAX_INTENTOS_USUARIO) {
            $nuevoBloqueo    = $ahora + AB_BLOQUEO_USUARIO_SEG;
            $bloqueadoCuenta = true;
            $retryCuenta     = AB_BLOQUEO_USUARIO_SEG;
        }

        if ($dbLista) {
            ab_guardar_anomalia_db($conexion, $claveUsr, $intentosCuenta, $nuevoBloqueo, $ahora);
        } else {
            ab_guardar_archivo($claveUsr, [
                'intentos'        => $intentosCuenta,
                'bloqueado_hasta' => $nuevoBloqueo,
                'ultimo_intento'  => $ahora,
            ]);
        }
    }

    // 3. Contabilizar fallo agregado por IP (detecta fuerza bruta multiusuario)
    $estadoIp = $dbLista ? ab_obtener_anomalia_db($conexion, $claveIp) : ab_leer_archivo($claveIp);
    if ($estadoIp === null) {
        $estadoIp = ['intentos' => 0, 'bloqueado_hasta' => null, 'ultimo_intento' => 0];
    }
    $ventanaExpirada = ($estadoIp['ultimo_intento'] + AB_VENTANA_IP_SEG) <= $ahora;
    $bloqueoExpirado = ($estadoIp['bloqueado_hasta'] !== null && $estadoIp['bloqueado_hasta'] <= $ahora);
    $intentosIp      = ($ventanaExpirada || $bloqueoExpirado) ? 1 : ($estadoIp['intentos'] + 1);
    $bloqueoIpHasta  = null;
    $bloqueadoIp     = false;

    if ($intentosIp >= AB_MAX_INTENTOS_IP) {
        $bloqueoIpHasta = $ahora + AB_BLOQUEO_IP_SEG;
        $bloqueadoIp    = true;
    }

    if ($dbLista) {
        ab_guardar_anomalia_db($conexion, $claveIp, $intentosIp, $bloqueoIpHasta, $ahora);
    } else {
        ab_guardar_archivo($claveIp, [
            'intentos'        => $intentosIp,
            'bloqueado_hasta' => $bloqueoIpHasta,
            'ultimo_intento'  => $ahora,
        ]);
    }

    // 4. Registrar evento LOGIN_FAIL en logs/security.log
    sec_registrar_evento(
        SEC_EVT_LOGIN_FAIL,
        $username,
        [
            'razon'             => $razon,
            'intentos_cuenta'   => $intentosCuenta,
            'umbral_cuenta'     => AB_MAX_INTENTOS_USUARIO,
            'intentos_ip'       => $intentosIp,
            'umbral_ip'         => AB_MAX_INTENTOS_IP,
        ],
        'WARNING'
    );

    // 5. Generar alertas en logs/security.log si se activo bloqueo
    if ($bloqueadoCuenta) {
        sec_registrar_alerta(
            SEC_EVT_ACCOUNT_LOCKED,
            $username,
            [
                'tipo_bloqueo'      => 'cuenta',
                'intentos_fallidos' => $intentosCuenta,
                'duracion_seg'      => AB_BLOQUEO_USUARIO_SEG,
                'retry_after'       => $retryCuenta,
                'bloqueado_hasta'   => date('c', $ahora + $retryCuenta),
            ]
        );
    }

    if ($bloqueadoIp) {
        sec_registrar_alerta(
            SEC_EVT_ANOMALY_ALERT,
            $username,
            [
                'tipo_bloqueo'    => 'ip_anomalia',
                'intentos_ip'     => $intentosIp,
                'duracion_seg'    => AB_BLOQUEO_IP_SEG,
                'retry_after'     => AB_BLOQUEO_IP_SEG,
                'bloqueado_hasta' => date('c', $ahora + AB_BLOQUEO_IP_SEG),
            ]
        );
    }

    $bloqueado = $bloqueadoCuenta || $bloqueadoIp;
    $retry     = $bloqueadoCuenta ? $retryCuenta : ($bloqueadoIp ? AB_BLOQUEO_IP_SEG : 0);
    $motivo    = $bloqueadoCuenta ? 'cuenta' : ($bloqueadoIp ? 'ip' : null);

    return [
        'bloqueado'    => $bloqueado,
        'intentos'     => $intentosCuenta,
        'max_intentos' => AB_MAX_INTENTOS_USUARIO,
        'restantes'    => max(0, AB_MAX_INTENTOS_USUARIO - $intentosCuenta),
        'retry_after'  => $retry,
        'motivo'       => $motivo,
    ];
}

/**
 * Reinicia el contador de intentos fallidos tras una autenticacion exitosa
 * y registra el evento LOGIN_SUCCESS para no repudio.
 */
function ab_reiniciar_intentos(?mysqli $conexion, string $username): void {
    $conexion = ab_conexion($conexion);
    $ip       = sec_ip_cliente();

    if ($conexion !== null && ab_asegurar_esquema($conexion)) {
        $stmt = @$conexion->prepare(
            "UPDATE tbl_usuarios SET intentos_fallidos = 0, bloqueado_hasta = NULL, ultimo_intento_fallido = NULL WHERE username = ?"
        );
        if ($stmt) {
            $stmt->bind_param('s', $username);
            @$stmt->execute();
            $stmt->close();
        }
    }

    ab_limpiar_anomalia($conexion, ab_clave_entidad('user', $username));
    ab_limpiar_anomalia($conexion, ab_clave_entidad('ip', $ip));

    sec_registrar_evento(
        SEC_EVT_LOGIN_SUCCESS,
        $username,
        ['resultado' => 'autenticacion_exitosa'],
        'INFO'
    );
}

/**
 * Desbloquea manualmente una cuenta o IP (uso exclusivo del administrador).
 */
function ab_desbloquear_cuenta(?mysqli $conexion, string $username, string $adminActor = 'admin'): bool {
    $conexion = ab_conexion($conexion);
    $ok       = false;

    if ($conexion !== null && ab_asegurar_esquema($conexion)) {
        $stmt = @$conexion->prepare(
            "UPDATE tbl_usuarios SET intentos_fallidos = 0, bloqueado_hasta = NULL, ultimo_intento_fallido = NULL WHERE username = ?"
        );
        if ($stmt) {
            $stmt->bind_param('s', $username);
            $ok = @$stmt->execute();
            $stmt->close();
        }
    }

    ab_limpiar_anomalia($conexion, ab_clave_entidad('user', $username));
    sec_registrar_evento(
        SEC_EVT_ACCOUNT_UNLOCKED,
        $username,
        ['desbloqueado_por' => $adminActor],
        'INFO'
    );

    return $ok;
}

/**
 * Emite cabeceras HTTP 423 Locked + Retry-After y devuelve el payload JSON estandar.
 *
 * @return array{error:string,locked:bool,retry_after:int,motivo:string}
 */
function ab_construir_respuesta_bloqueo(int $retry_after, string $motivo = 'cuenta'): array {
    $retry_after = max(1, $retry_after);
    $minutos     = (int)ceil($retry_after / 60);

    if (!headers_sent()) {
        http_response_code(423);
        header('Retry-After: ' . $retry_after);
        header('Content-Type: application/json; charset=utf-8');
    }

    $mensaje = ($motivo === 'ip')
        ? "Acceso bloqueado temporalmente por actividad anomala desde su IP. Intente nuevamente en {$minutos} minuto(s)."
        : "Cuenta bloqueada temporalmente por multiples intentos fallidos. Intente nuevamente en {$minutos} minuto(s).";

    return [
        'error'       => $mensaje,
        'locked'      => true,
        'retry_after' => $retry_after,
        'motivo'      => $motivo,
    ];
}

<?php
/**
 * Endpoint legado de inicio de sesion por GET.
 *
 * Control 1 - Rate Limiting (Jairo Jhoel Ramirez):
 * Este archivo exponia usuario y contrasena en la URL (y por tanto en los
 * logs de Apache) y permitia fuerza bruta sin limite alguno. El frontend
 * NO lo utiliza: el login real es POST a controller/c_usuarios.php?action=login.
 *
 * Por ello el acceso directo queda bloqueado con HTTP 403, y ademas se
 * aplica limitacion de tasa por IP para que un atacante no pueda usar este
 * endpoint como vector de saturacion.
 */

session_start();
include_once(__DIR__ . "/../config/c_conexion.php");
include_once(__DIR__ . "/../config/rate_limiter.php");

// 1) Limitar la tasa de peticiones por IP (3 por minuto) antes de cualquier
//    otro procesamiento: responde 429 + Retry-After si se supera el umbral.
rl_aplicar_ip("legacy_login_ip");

// 2) Bloquear el acceso directo por GET a este archivo.
$acceso_directo = isset($_SERVER["SCRIPT_FILENAME"])
    && realpath($_SERVER["SCRIPT_FILENAME"]) === realpath(__FILE__);

if ($acceso_directo || $_SERVER["REQUEST_METHOD"] === "GET") {
    http_response_code(403);
    header("Content-Type: application/json; charset=utf-8");
    echo json_encode([
        "error" => "Acceso directo no permitido. Use POST controller/c_usuarios.php?action=login."
    ]);
    exit;
}

// Si se llega aqui, el archivo fue incluido por otro script por un metodo
// distinto de GET; no expone ninguna logica de autenticacion propia.

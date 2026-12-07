<?php
session_start();
// Control 1 - Rate Limiting (Jairo Jhoel Ramirez)
include_once("../config/rate_limiter.php");
include_once("../model/m_usuarios.php");
// Control 2 - Bloqueo por Anomalias y Monitoreo (Kevin Bryan Parra)
include_once("../config/security_logger.php");
include_once("../config/anomaly_blocker.php");

class ControladorUsuarios {
    private $modelo;
    private $conexion;
    
    public function __construct() {
        global $conexion;
        $this->conexion = ($conexion instanceof mysqli) ? $conexion : null;
        $this->modelo = new Usuarios($conexion);
    }
    
    // Verificar si el usuario está autenticado
    public function estaAutenticado() {
        return isset($_SESSION['usuario_id']);
    }
    
    // Verificar si el usuario es administrador
    public function esAdmin() {
        return isset($_SESSION['tipo_usuario']) && $_SESSION['tipo_usuario'] === 'admin';
    }
    
    
    // Procesar inicio de sesión
    public function procesarLogin() {
        if ($_SERVER["REQUEST_METHOD"] == "POST") {
            $username = isset($_POST["username"]) ? trim((string)$_POST["username"]) : "";
            $password = isset($_POST["password"]) ? (string)$_POST["password"] : "";
            
            // Validar que los campos no estén vacíos
            if (empty($username) || empty($password)) {
                return ["error" => "Por favor, complete todos los campos."];
            }

            // Control 2: verificar si la cuenta o la IP se encuentran bloqueadas por anomalias
            $estadoBloqueo = ab_verificar_bloqueo($this->conexion, $username);
            if ($estadoBloqueo['bloqueado']) {
                sec_registrar_alerta(
                    SEC_EVT_ACCOUNT_LOCKED,
                    $username,
                    [
                        'accion'      => 'intento_sobre_bloqueo_activo',
                        'motivo'      => $estadoBloqueo['motivo'],
                        'retry_after' => $estadoBloqueo['retry_after'],
                    ]
                );
                return ab_construir_respuesta_bloqueo(
                    $estadoBloqueo['retry_after'],
                    $estadoBloqueo['motivo'] ?? 'cuenta'
                );
            }
            
            // Autenticar usuario
            $resultado = $this->modelo->autenticar($username, $password);
            
            if (isset($resultado["success"])) {
                // Control 2: reiniciar contador de fallos y registrar acceso legitimo
                ab_reiniciar_intentos($this->conexion, $username);
                if (session_status() === PHP_SESSION_ACTIVE) {
                    @session_regenerate_id(true);
                }

                // Iniciar sesión
                $_SESSION['usuario_id'] = $resultado['usuario']['id'];
                $_SESSION['nombre'] = $resultado['usuario']['nombre'];
                $_SESSION['apellido'] = $resultado['usuario']['apellido'];
                $_SESSION['email'] = $resultado['usuario']['email'];
                $_SESSION['username'] = $resultado['usuario']['username'];
                $_SESSION['tipo_usuario'] = $resultado['usuario']['tipo_usuario'];
                
                // Establecer cookies para el manejo de sesión en el cliente
                $nombre_completo = $resultado['usuario']['nombre'] . ' ' . $resultado['usuario']['apellido'];
                setcookie('user_logged_in', 'true', time() + (7 * 24 * 60 * 60), '/');
                setcookie('username', $nombre_completo, time() + (7 * 24 * 60 * 60), '/');
                setcookie('user_role', $resultado['usuario']['tipo_usuario'], time() + (7 * 24 * 60 * 60), '/');
                
                // Redireccionar según el tipo de usuario
                $redirect = "../../index.html";
                if ($_SESSION['tipo_usuario'] === 'admin') {
                    $redirect = "../../view/admin/v_dashboard_completo.html";
                }
                
                return ["success" => "Inicio de sesión exitoso.", "redirect" => $redirect];
            } else {
                // Cuenta desactivada administrativamente: registrar sin alterar umbral de fuerza bruta
                if (isset($resultado['error']) && stripos($resultado['error'], 'desactivada') !== false) {
                    sec_registrar_evento(
                        SEC_EVT_LOGIN_FAIL,
                        $username,
                        ['razon' => 'cuenta_desactivada'],
                        'WARNING'
                    );
                    return $resultado;
                }

                // Control 2: contabilizar fallo consecutivo y bloquear si llega al umbral (5 fallos -> 15 min)
                $fallo = ab_registrar_fallo($this->conexion, $username, $resultado['error'] ?? 'credenciales_invalidas');
                if ($fallo['bloqueado']) {
                    return ab_construir_respuesta_bloqueo(
                        $fallo['retry_after'],
                        $fallo['motivo'] ?? 'cuenta'
                    );
                }

                return [
                    "error"              => "Usuario o contraseña incorrectos. Intentos restantes: " . $fallo['restantes'] . ".",
                    "intentos_restantes" => $fallo['restantes'],
                ];
            }
        }
        
        return ["error" => "Método no permitido."];
    }
    
    // Procesar registro de usuario
    public function procesarRegistro() {
        if ($_SERVER["REQUEST_METHOD"] == "POST") {
            $nombre = isset($_POST["nombre"]) ? $_POST["nombre"] : "";
            $apellido = isset($_POST["apellido"]) ? $_POST["apellido"] : "";
            $email = isset($_POST["email"]) ? $_POST["email"] : "";
            $username = isset($_POST["username"]) ? $_POST["username"] : "";
            $password = isset($_POST["password"]) ? $_POST["password"] : "";
            $telefono = isset($_POST["telefono"]) ? $_POST["telefono"] : null;
            
            // Validar que los campos requeridos no estén vacíos
            if (empty($nombre) || empty($apellido) || empty($email) || empty($username) || empty($password)) {
                return ["error" => "Por favor, complete todos los campos requeridos."];
            }
            
            // Validar formato de email
            if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
                return ["error" => "El formato del email no es válido."];
            }
            
            // Validar longitud de contraseña
            if (strlen($password) < 6) {
                return ["error" => "La contraseña debe tener al menos 6 caracteres."];
            }
            
            // Crear usuario
            $resultado = $this->modelo->crear($nombre, $apellido, $email, $username, $password, $telefono);
            
            if (isset($resultado["success"])) {
                return ["success" => "Registro exitoso. Ahora puedes iniciar sesión.", "redirect" => "v_login.html"];
            } else {
                return $resultado; // Devolver error
            }
        }
        
        return ["error" => "Método no permitido."];
    }
    
    // Cerrar sesión
    public function cerrarSesion() {
        // Destruir todas las variables de sesión
        $_SESSION = [];
        
        // Si se desea destruir la sesión completamente, borrar también la cookie de sesión
        if (ini_get("session.use_cookies")) {
            $params = session_get_cookie_params();
            setcookie(session_name(), '', time() - 42000,
                $params["path"], $params["domain"],
                $params["secure"], $params["httponly"]
            );
        }
        
        // Eliminar cookies de sesión del cliente
        setcookie('user_logged_in', '', time() - 3600, '/');
        setcookie('username', '', time() - 3600, '/');
        setcookie('user_role', '', time() - 3600, '/');
        
        // Finalmente, destruir la sesión
        session_destroy();
        
        return ["success" => "Sesión cerrada exitosamente.", "redirect" => "index.html"];
    }
    
    // Obtener todos los usuarios (solo admin)
    public function obtenerTodos() {
        if (!$this->esAdmin()) {
            return ["error" => "No tiene permisos para realizar esta acción."];
        }
        
        return $this->modelo->obtenerTodos();
    }
    
    // Obtener un usuario por ID (solo admin o el propio usuario)
    public function obtenerPorId($id) {
        if (!$this->estaAutenticado()) {
            return ["error" => "Debe iniciar sesión para realizar esta acción."];
        }
        
        if (!$this->esAdmin() && $_SESSION['usuario_id'] != $id) {
            return ["error" => "No tiene permisos para realizar esta acción."];
        }
        
        return $this->modelo->obtenerPorId($id);
    }
    
    // Actualizar un usuario (solo admin o el propio usuario)
    public function actualizar() {
        if ($_SERVER["REQUEST_METHOD"] == "POST") {
            if (!$this->estaAutenticado()) {
                return ["error" => "Debe iniciar sesión para realizar esta acción."];
            }
            
            $id = isset($_POST["id"]) ? $_POST["id"] : "";
            
            if (!$this->esAdmin() && $_SESSION['usuario_id'] != $id) {
                return ["error" => "No tiene permisos para realizar esta acción."];
            }
            
            $nombre = isset($_POST["nombre"]) ? $_POST["nombre"] : "";
            $apellido = isset($_POST["apellido"]) ? $_POST["apellido"] : "";
            $email = isset($_POST["email"]) ? $_POST["email"] : "";
            $username = isset($_POST["username"]) ? $_POST["username"] : "";
            $telefono = isset($_POST["telefono"]) ? $_POST["telefono"] : null;
            
            // Validar que los campos requeridos no estén vacíos
            if (empty($nombre) || empty($apellido) || empty($email) || empty($username)) {
                return ["error" => "Por favor, complete todos los campos requeridos."];
            }
            
            // Validar formato de email
            if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
                return ["error" => "El formato del email no es válido."];
            }
            
            // Solo el admin puede cambiar el tipo de usuario y el estado
            $tipo_usuario = null;
            $activo = true;
            
            if ($this->esAdmin()) {
                $tipo_usuario = isset($_POST["tipo_usuario"]) ? $_POST["tipo_usuario"] : null;
                $activo = isset($_POST["activo"]) ? (bool)$_POST["activo"] : true;
            }
            
            // Actualizar usuario
            $resultado = $this->modelo->actualizar($id, $nombre, $apellido, $email, $username, $telefono, $tipo_usuario, $activo);
            
            if (isset($resultado["success"])) {
                // Si el usuario actualizó su propio perfil, actualizar la sesión
                if ($_SESSION['usuario_id'] == $id) {
                    $_SESSION['nombre'] = $nombre;
                    $_SESSION['apellido'] = $apellido;
                    $_SESSION['email'] = $email;
                    $_SESSION['username'] = $username;
                    
                    if ($tipo_usuario !== null) {
                        $_SESSION['tipo_usuario'] = $tipo_usuario;
                    }
                }
                
                return ["success" => "Usuario actualizado exitosamente."];
            } else {
                return $resultado; // Devolver error
            }
        }
        
        return ["error" => "Método no permitido."];
    }
    
    // Cambiar contraseña (solo admin o el propio usuario)
    public function cambiarPassword() {
        if ($_SERVER["REQUEST_METHOD"] == "POST") {
            if (!$this->estaAutenticado()) {
                return ["error" => "Debe iniciar sesión para realizar esta acción."];
            }
            
            $id = isset($_POST["id"]) ? $_POST["id"] : "";
            
            if (!$this->esAdmin() && $_SESSION['usuario_id'] != $id) {
                return ["error" => "No tiene permisos para realizar esta acción."];
            }
            
            $password = isset($_POST["password"]) ? $_POST["password"] : "";
            $password_confirm = isset($_POST["password_confirm"]) ? $_POST["password_confirm"] : "";
            
            // Validar que los campos no estén vacíos
            if (empty($password) || empty($password_confirm)) {
                return ["error" => "Por favor, complete todos los campos."];
            }
            
            // Validar que las contraseñas coincidan
            if ($password !== $password_confirm) {
                return ["error" => "Las contraseñas no coinciden."];
            }
            
            // Validar longitud de contraseña
            if (strlen($password) < 6) {
                return ["error" => "La contraseña debe tener al menos 6 caracteres."];
            }
            
            // Cambiar contraseña
            $resultado = $this->modelo->cambiarPassword($id, $password);
            
            return $resultado;
        }
        
        return ["error" => "Método no permitido."];
    }
    
    // Eliminar un usuario (solo admin)
    public function eliminar() {
        if ($_SERVER["REQUEST_METHOD"] == "POST") {
            if (!$this->esAdmin()) {
                return ["error" => "No tiene permisos para realizar esta acción."];
            }
            
            $id = isset($_POST["id"]) ? $_POST["id"] : "";
            
            // No permitir eliminar al propio usuario
            if ($_SESSION['usuario_id'] == $id) {
                return ["error" => "No puede eliminar su propio usuario."];
            }
            
            // Eliminar usuario
            $resultado = $this->modelo->eliminar($id);
            
            return $resultado;
        }
        
        return ["error" => "Método no permitido."];
    }
    
    // Obtener información del usuario actual
    public function obtenerUsuarioActual() {
        if ($this->estaAutenticado()) {
            return [
                "usuario_id" => $_SESSION['usuario_id'],
                "nombre" => $_SESSION['nombre'],
                "apellido" => $_SESSION['apellido'],
                "email" => $_SESSION['email'],
                "username" => $_SESSION['username'],
                "tipo_usuario" => $_SESSION['tipo_usuario']
            ];
        } else {
            return ["error" => "Usuario no autenticado."];
        }
    }

    // Obtener registros recientes de seguridad (solo admin)
    public function obtenerLogsSeguridad() {
        if (!$this->esAdmin()) {
            if (!headers_sent()) {
                http_response_code(403);
            }
            return ["error" => "No tiene permisos para realizar esta acción."];
        }

        $limite = isset($_GET["limit"]) ? max(1, min(200, (int)$_GET["limit"])) : 50;
        $evento = isset($_GET["event"]) && $_GET["event"] !== "" ? (string)$_GET["event"] : null;

        return ["logs" => sec_leer_eventos($limite, $evento)];
    }

    // Desbloquear manualmente una cuenta (solo admin)
    public function desbloquearCuenta() {
        if ($_SERVER["REQUEST_METHOD"] !== "POST") {
            return ["error" => "Método no permitido."];
        }
        if (!$this->esAdmin()) {
            if (!headers_sent()) {
                http_response_code(403);
            }
            return ["error" => "No tiene permisos para realizar esta acción."];
        }

        $username = isset($_POST["username"]) ? trim((string)$_POST["username"]) : "";
        if ($username === "") {
            return ["error" => "Debe indicar el nombre de usuario a desbloquear."];
        }

        $actor = $_SESSION['username'] ?? 'admin';
        ab_desbloquear_cuenta($this->conexion, $username, $actor);

        return ["success" => "Cuenta desbloqueada exitosamente."];
    }
}

// Crear instancia del controlador
$controladorUsuarios = new ControladorUsuarios();

// Procesar la acción solicitada
$accion = isset($_GET["action"]) ? $_GET["action"] : "";

switch ($accion) {
    case "login":
        // Control 1: limite de 5 intentos por minuto, por IP y por usuario.
        rl_aplicar_ip("login_ip");
        $usuario_intento = isset($_POST["username"]) ? (string)$_POST["username"] : "";
        if ($usuario_intento !== "") {
            rl_aplicar("login_usuario", $usuario_intento);
        }
        $resultado = $controladorUsuarios->procesarLogin();
        echo json_encode($resultado);
        break;
        
    case "register":
        $resultado = $controladorUsuarios->procesarRegistro();
        echo json_encode($resultado);
        break;
        
    case "logout":
        $resultado = $controladorUsuarios->cerrarSesion();
        echo json_encode($resultado);
        break;
        
    case "obtener_todos":
        $usuarios = $controladorUsuarios->obtenerTodos();
        echo json_encode($usuarios);
        break;
        
    case "obtener_por_id":
        $id = isset($_GET["id"]) ? $_GET["id"] : "";
        $usuario = $controladorUsuarios->obtenerPorId($id);
        echo json_encode($usuario);
        break;
        
    case "actualizar":
        $resultado = $controladorUsuarios->actualizar();
        echo json_encode($resultado);
        break;
        
    case "cambiar_password":
        $resultado = $controladorUsuarios->cambiarPassword();
        echo json_encode($resultado);
        break;
        
    case "eliminar":
        $resultado = $controladorUsuarios->eliminar();
        echo json_encode($resultado);
        break;
        
    case "usuario_actual":
        $usuario = $controladorUsuarios->obtenerUsuarioActual();
        echo json_encode($usuario);
        break;
        
    case "check_session":
        if ($controladorUsuarios->estaAutenticado()) {
            echo json_encode([
                "logged_in" => true,
                "usuario_id" => $_SESSION['usuario_id'],
                "nombre" => $_SESSION['nombre'],
                "apellido" => $_SESSION['apellido'],
                "email" => $_SESSION['email'],
                "username" => $_SESSION['username'],
                "tipo_usuario" => $_SESSION['tipo_usuario']
            ]);
        } else {
            echo json_encode(["logged_in" => false]);
        }
        break;

    case "security_logs":
        echo json_encode($controladorUsuarios->obtenerLogsSeguridad());
        break;

    case "unlock_account":
        echo json_encode($controladorUsuarios->desbloquearCuenta());
        break;
        
    default:
        echo json_encode(["error" => "Acción no válida."]);
        break;
}
?>
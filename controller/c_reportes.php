<?php
session_start();
// Control 1 - Rate Limiting (Jairo Jhoel Ramirez)
include_once("../config/rate_limiter.php");
include_once("../model/m_reportes.php");

class ControladorReportes {
    private $modelo;
    
    public function __construct() {
        global $conexion;
        $this->modelo = new Reportes($conexion);
    }
    
    // Verificar si el usuario esta autenticado
    private function estaAutenticado() {
        return isset($_SESSION['usuario_id']);
    }
    
    // Verificar si el usuario es administrador
    private function esAdmin() {
        return isset($_SESSION['tipo_usuario']) && $_SESSION['tipo_usuario'] === 'admin';
    }
    
    // Generar reporte de productos (solo admin)
    public function generarReporteProductos() {
        if (!$this->estaAutenticado() || !$this->esAdmin()) {
            echo json_encode(["error" => "No tiene permisos para realizar esta accion."]);
            exit;
        }
        
        $periodo = isset($_GET["periodo"]) ? $_GET["periodo"] : "mensual";
        $fecha_inicio = isset($_GET["fecha_inicio"]) ? $_GET["fecha_inicio"] : null;
        $fecha_fin = isset($_GET["fecha_fin"]) ? $_GET["fecha_fin"] : null;
        $preview = isset($_GET["preview"]) ? $_GET["preview"] : false;
        
        $this->modelo->generarReporteProductos($periodo, $fecha_inicio, $fecha_fin, $preview);
    }
    
    // Generar reporte de ventas por periodo (solo admin)
    public function generarReporteVentas() {
        if (!$this->estaAutenticado() || !$this->esAdmin()) {
            echo json_encode(["error" => "No tiene permisos para realizar esta accion."]);
            exit;
        }
        
        $periodo = isset($_GET["periodo"]) ? $_GET["periodo"] : "mensual";
        $fecha_inicio = isset($_GET["fecha_inicio"]) ? $_GET["fecha_inicio"] : date('Y-m-01');
        $fecha_fin = isset($_GET["fecha_fin"]) ? $_GET["fecha_fin"] : date('Y-m-d');
        $preview = isset($_GET["preview"]) ? $_GET["preview"] : false;
        
        $this->modelo->generarReporteVentas($periodo, $fecha_inicio, $fecha_fin, $preview);
    }
    
    // Generar reporte de inventario con stock bajo (solo admin)
    public function generarReporteStockBajo() {
        if (!$this->estaAutenticado() || !$this->esAdmin()) {
            echo json_encode(["error" => "No tiene permisos para realizar esta accion."]);
            exit;
        }
        
        $periodo = isset($_GET["periodo"]) ? $_GET["periodo"] : "mensual";
        $fecha_inicio = isset($_GET["fecha_inicio"]) ? $_GET["fecha_inicio"] : null;
        $fecha_fin = isset($_GET["fecha_fin"]) ? $_GET["fecha_fin"] : null;
        $preview = isset($_GET["preview"]) ? $_GET["preview"] : false;
        
        $this->modelo->generarReporteStockBajo($periodo, $fecha_inicio, $fecha_fin, $preview);
    }
    
    // Generar reporte de usuarios registrados (solo admin)
    public function generarReporteUsuarios() {
        if (!$this->estaAutenticado() || !$this->esAdmin()) {
            echo json_encode(["error" => "No tiene permisos para realizar esta accion."]);
            exit;
        }
        
        $periodo = isset($_GET["periodo"]) ? $_GET["periodo"] : "mensual";
        $fecha_inicio = isset($_GET["fecha_inicio"]) ? $_GET["fecha_inicio"] : null;
        $fecha_fin = isset($_GET["fecha_fin"]) ? $_GET["fecha_fin"] : null;
        $preview = isset($_GET["preview"]) ? $_GET["preview"] : false;
        
        $this->modelo->generarReporteUsuarios($periodo, $fecha_inicio, $fecha_fin, $preview);
    }
    
    // Generar reporte detallado de un pedido
    public function generarReportePedido() {
        if (!$this->estaAutenticado()) {
            echo json_encode(["error" => "Debe iniciar sesion para realizar esta accion."]);
            exit;
        }
        
        $pedido_id = isset($_GET["id"]) ? $_GET["id"] : "";
        
        if (empty($pedido_id)) {
            echo json_encode(["error" => "ID de pedido no proporcionado."]);
            exit;
        }
        
        // Verificar si el usuario tiene permisos para ver el pedido
        include_once("../model/m_pedidos.php");
        $modeloPedidos = new Pedidos($GLOBALS['conexion']);
        $pedido = $modeloPedidos->obtenerPorId($pedido_id);
        
        if (!$pedido) {
            echo json_encode(["error" => "Pedido no encontrado."]);
            exit;
        }
        
        // Si no es admin, solo puede ver sus propios pedidos
        if (!$this->esAdmin() && $pedido['usuario_id'] != $_SESSION['usuario_id']) {
            echo json_encode(["error" => "No tiene permisos para ver este pedido."]);
            exit;
        }
        
        $periodo = isset($_GET["periodo"]) ? $_GET["periodo"] : "mensual";
        $fecha_inicio = isset($_GET["fecha_inicio"]) ? $_GET["fecha_inicio"] : null;
        $fecha_fin = isset($_GET["fecha_fin"]) ? $_GET["fecha_fin"] : null;
        $preview = isset($_GET["preview"]) ? $_GET["preview"] : false;
        
        $resultado = $this->modelo->generarReportePedido($pedido_id, $periodo, $fecha_inicio, $fecha_fin, $preview);
        
        if (!$resultado) {
            echo json_encode(["error" => "Error al generar el reporte del pedido."]);
            exit;
        }
    }
}

// Crear instancia del controlador
$controladorReportes = new ControladorReportes();

// Procesar la acción solicitada
$accion = isset($_GET["action"]) ? $_GET["action"] : "";

switch ($accion) {
    case "reporte_productos":
        $controladorReportes->generarReporteProductos();
        break;
        
    case "reporte_ventas":
        // Control 1: endpoint costoso (agregados + PDF), 5 por minuto.
        rl_aplicar_ip("reportes_ip");
        if (isset($_SESSION["usuario_id"])) {
            rl_aplicar("reportes_usuario", (string)$_SESSION["usuario_id"]);
        }
        $controladorReportes->generarReporteVentas();
        break;
        
    case "reporte_stock_bajo":
        $controladorReportes->generarReporteStockBajo();
        break;
        
    case "reporte_usuarios":
        $controladorReportes->generarReporteUsuarios();
        break;
        
    case "reporte_pedido":
        $controladorReportes->generarReportePedido();
        break;
        
    default:
        echo json_encode(["error" => "Accion no valida."]);
        break;
}
?>
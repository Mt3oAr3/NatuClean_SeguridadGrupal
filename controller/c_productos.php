<?php
session_start();
// Control 1 - Rate Limiting (Jairo Jhoel Ramirez)
include_once("../config/rate_limiter.php");
include_once("../model/m_productos.php");

class ControladorProductos {
    private $modelo;
    
    public function __construct() {
        global $conexion;
        $this->modelo = new Productos($conexion);
    }
    
    // Verificar si el usuario está autenticado
    private function estaAutenticado() {
        return isset($_SESSION['usuario_id']);
    }
    
    // Verificar si el usuario es administrador
    private function esAdmin() {
        return isset($_SESSION['tipo_usuario']) && $_SESSION['tipo_usuario'] === 'admin';
    }
    
    // Obtener todos los productos
    public function obtenerTodos() {
        return $this->modelo->obtenerTodos();
    }
    
    // Obtener productos activos
    public function obtenerActivos() {
        return $this->modelo->obtenerActivos();
    }
    
    // Obtener productos por categoría
    public function obtenerPorCategoria() {
        $categoria_id = isset($_GET["categoria_id"]) ? $_GET["categoria_id"] : "";
        
        if (empty($categoria_id)) {
            return ["error" => "ID de categoría no proporcionado."];
        }
        
        return $this->modelo->obtenerPorCategoria($categoria_id);
    }
    
    // Obtener un producto por ID
    public function obtenerPorId() {
        $id = isset($_GET["id"]) ? $_GET["id"] : "";
        
        if (empty($id)) {
            return ["error" => "ID de producto no proporcionado."];
        }
        
        $producto = $this->modelo->obtenerPorId($id);
        
        if ($producto) {
            return $producto;
        } else {
            return ["error" => "Producto no encontrado."];
        }
    }
    
    // Buscar productos
    public function buscar() {
        $termino = isset($_GET["termino"]) ? $_GET["termino"] : "";
        
        if (empty($termino)) {
            return ["error" => "Término de búsqueda no proporcionado."];
        }
        
        return $this->modelo->buscar($termino);
    }
    
    // Crear un nuevo producto (solo admin)
    public function crear() {
        if ($_SERVER["REQUEST_METHOD"] == "POST") {
            if (!$this->estaAutenticado() || !$this->esAdmin()) {
                return ["error" => "No tiene permisos para realizar esta acción."];
            }
            
            $nombre = isset($_POST["nombre"]) ? $_POST["nombre"] : "";
            $descripcion = isset($_POST["descripcion"]) ? $_POST["descripcion"] : "";
            $categoria_id = isset($_POST["categoria_id"]) ? $_POST["categoria_id"] : "";
            $precio = isset($_POST["precio"]) ? $_POST["precio"] : "";
            $stock = isset($_POST["stock"]) ? $_POST["stock"] : "";
            $stock_minimo = isset($_POST["stock_minimo"]) ? $_POST["stock_minimo"] : 5;
            $imagen = null;
            
            // Validar campos obligatorios
            if (empty($nombre) || empty($precio) || empty($stock)) {
                return ["error" => "Los campos nombre, precio y stock son obligatorios."];
            }
            
            // Validar que precio y stock sean números válidos
            if (!is_numeric($precio) || $precio <= 0) {
                return ["error" => "El precio debe ser un número mayor que cero."];
            }
            
            if (!is_numeric($stock) || $stock < 0) {
                return ["error" => "El stock debe ser un número no negativo."];
            }
            
            // Procesar imagen si se ha subido
            if (isset($_FILES["imagen"]) && $_FILES["imagen"]["error"] == 0) {
                $imagen_nombre = $_FILES["imagen"]["name"];
                $imagen_temp = $_FILES["imagen"]["tmp_name"];
                $imagen_tipo = $_FILES["imagen"]["type"];
                
                // Validar tipo de imagen
                $tipos_permitidos = ["image/jpeg", "image/jpg", "image/png", "image/gif"];
                if (!in_array($imagen_tipo, $tipos_permitidos)) {
                    return ["error" => "Tipo de imagen no permitido. Solo se permiten JPEG, PNG y GIF."];
                }
                
                // Generar nombre único para la imagen
                $extension = pathinfo($imagen_nombre, PATHINFO_EXTENSION);
                $imagen = uniqid() . "." . $extension;
                
                // Directorio de destino
                $directorio = "../public/img/productos/";
                
                // Crear directorio si no existe
                if (!file_exists($directorio)) {
                    mkdir($directorio, 0777, true);
                }
                
                // Mover imagen al directorio de destino
                if (!move_uploaded_file($imagen_temp, $directorio . $imagen)) {
                    return ["error" => "Error al subir la imagen."];
                }
            }
            
            // Crear producto
            $resultado = $this->modelo->crear($nombre, $descripcion, $categoria_id, $precio, $stock, $stock_minimo, $imagen);
            
            return $resultado;
        }
        
        return ["error" => "Método no permitido."];
    }
    
    // Actualizar un producto existente (solo admin)
    public function actualizar() {
        if ($_SERVER["REQUEST_METHOD"] == "POST") {
            if (!$this->estaAutenticado() || !$this->esAdmin()) {
                return ["error" => "No tiene permisos para realizar esta acción."];
            }
            
            $id = isset($_POST["id"]) ? $_POST["id"] : "";
            $nombre = isset($_POST["nombre"]) ? $_POST["nombre"] : "";
            $descripcion = isset($_POST["descripcion"]) ? $_POST["descripcion"] : "";
            $categoria_id = isset($_POST["categoria_id"]) ? $_POST["categoria_id"] : "";
            $precio = isset($_POST["precio"]) ? $_POST["precio"] : "";
            $stock = isset($_POST["stock"]) ? $_POST["stock"] : "";
            $stock_minimo = isset($_POST["stock_minimo"]) ? $_POST["stock_minimo"] : 5;
            $activo = isset($_POST["activo"]) ? (bool)$_POST["activo"] : true;
            
            // Validar campos obligatorios
            if (empty($id) || empty($nombre) || empty($precio) || empty($stock)) {
                return ["error" => "Los campos id, nombre, precio y stock son obligatorios."];
            }
            
            // Validar que precio y stock sean números válidos
            if (!is_numeric($precio) || $precio <= 0) {
                return ["error" => "El precio debe ser un número mayor que cero."];
            }
            
            if (!is_numeric($stock) || $stock < 0) {
                return ["error" => "El stock debe ser un número no negativo."];
            }
            
            // Obtener producto actual para verificar si ya tiene imagen
            $producto_actual = $this->modelo->obtenerPorId($id);
            if (!$producto_actual) {
                return ["error" => "Producto no encontrado."];
            }
            
            $imagen = $producto_actual['imagen']; // Mantener imagen actual por defecto
            
            // Procesar imagen si se ha subido una nueva
            if (isset($_FILES["imagen"]) && $_FILES["imagen"]["error"] == 0) {
                $imagen_nombre = $_FILES["imagen"]["name"];
                $imagen_temp = $_FILES["imagen"]["tmp_name"];
                $imagen_tipo = $_FILES["imagen"]["type"];
                
                // Validar tipo de imagen
                $tipos_permitidos = ["image/jpeg", "image/jpg", "image/png", "image/gif"];
                if (!in_array($imagen_tipo, $tipos_permitidos)) {
                    return ["error" => "Tipo de imagen no permitido. Solo se permiten JPEG, PNG y GIF."];
                }
                
                // Generar nombre único para la imagen
                $extension = pathinfo($imagen_nombre, PATHINFO_EXTENSION);
                $imagen = uniqid() . "." . $extension;
                
                // Directorio de destino
                $directorio = "../public/img/productos/";
                
                // Crear directorio si no existe
                if (!file_exists($directorio)) {
                    mkdir($directorio, 0777, true);
                }
                
                // Mover imagen al directorio de destino
                if (!move_uploaded_file($imagen_temp, $directorio . $imagen)) {
                    return ["error" => "Error al subir la imagen."];
                }
                
                // Eliminar imagen anterior si existe
                if ($producto_actual['imagen'] && file_exists($directorio . $producto_actual['imagen'])) {
                    unlink($directorio . $producto_actual['imagen']);
                }
            }
            
            // Actualizar producto
            $resultado = $this->modelo->actualizar($id, $nombre, $descripcion, $categoria_id, $precio, $stock, $stock_minimo, $imagen, $activo);
            
            return $resultado;
        }
        
        return ["error" => "Método no permitido."];
    }
    
    // Actualizar stock de un producto (solo admin)
    public function actualizarStock() {
        if ($_SERVER["REQUEST_METHOD"] == "POST") {
            if (!$this->estaAutenticado() || !$this->esAdmin()) {
                return ["error" => "No tiene permisos para realizar esta acción."];
            }
            
            $id = isset($_POST["id"]) ? $_POST["id"] : "";
            $cantidad = isset($_POST["cantidad"]) ? $_POST["cantidad"] : "";
            
            // Validar campos obligatorios
            if (empty($id) || !isset($_POST["cantidad"])) {
                return ["error" => "Los campos id y cantidad son obligatorios."];
            }
            
            // Validar que cantidad sea un número
            if (!is_numeric($cantidad)) {
                return ["error" => "La cantidad debe ser un número."];
            }
            
            // Actualizar stock
            $resultado = $this->modelo->actualizarStock($id, $cantidad);
            
            return $resultado;
        }
        
        return ["error" => "Método no permitido."];
    }
    
    // Eliminar un producto (solo admin)
    public function eliminar() {
        if ($_SERVER["REQUEST_METHOD"] == "POST") {
            if (!$this->estaAutenticado() || !$this->esAdmin()) {
                return ["error" => "No tiene permisos para realizar esta acción."];
            }
            
            $id = isset($_POST["id"]) ? $_POST["id"] : "";
            
            // Validar que el ID no esté vacío
            if (empty($id)) {
                return ["error" => "El ID del producto es obligatorio."];
            }
            
            // Obtener producto para eliminar imagen si existe
            $producto = $this->modelo->obtenerPorId($id);
            if (!$producto) {
                return ["error" => "Producto no encontrado."];
            }
            
            // Eliminar producto
            $resultado = $this->modelo->eliminar($id);
            
            if (isset($resultado["success"])) {
                // Eliminar imagen si existe
                if ($producto['imagen']) {
                    $directorio = "../public/img/productos/";
                    if (file_exists($directorio . $producto['imagen'])) {
                        unlink($directorio . $producto['imagen']);
                    }
                }
            }
            
            return $resultado;
        }
        
        return ["error" => "Método no permitido."];
    }
    
    // Cambiar estado de un producto (activar/desactivar) (solo admin)
    public function cambiarEstado() {
        if ($_SERVER["REQUEST_METHOD"] == "POST") {
            if (!$this->estaAutenticado() || !$this->esAdmin()) {
                return ["error" => "No tiene permisos para realizar esta acción."];
            }
            
            $id = isset($_POST["id"]) ? $_POST["id"] : "";
            $activo = isset($_POST["activo"]) ? (bool)$_POST["activo"] : true;
            
            // Validar que el ID no esté vacío
            if (empty($id)) {
                return ["error" => "El ID del producto es obligatorio."];
            }
            
            // Cambiar estado
            $resultado = $this->modelo->cambiarEstado($id, $activo);
            
            return $resultado;
        }
        
        return ["error" => "Método no permitido."];
    }
    
    // Obtener productos con stock bajo (solo admin)
    public function obtenerStockBajo() {
        if (!$this->estaAutenticado() || !$this->esAdmin()) {
            return ["error" => "No tiene permisos para realizar esta acción."];
        }
        
        return $this->modelo->obtenerStockBajo();
    }
    
    // Aplicar IVA global a todos los productos (solo admin)
    public function aplicarIVAGlobal() {
        if ($_SERVER["REQUEST_METHOD"] == "POST") {
            if (!$this->estaAutenticado() || !$this->esAdmin()) {
                return ["error" => "No tiene permisos para realizar esta acción."];
            }
            
            $nuevo_iva = isset($_POST["nuevo_iva"]) ? floatval($_POST["nuevo_iva"]) : null;
            
            // Validar que el IVA sea válido
            if ($nuevo_iva === null || $nuevo_iva < 0 || $nuevo_iva > 50) {
                return ["error" => "El valor de IVA debe estar entre 0 y 50%."];
            }
            
            // Aplicar IVA global
            $resultado = $this->modelo->aplicarIVAGlobal($nuevo_iva);
            
            return $resultado;
        }
        
        return ["error" => "Método no permitido."];
    }
}

// Crear instancia del controlador
$controladorProductos = new ControladorProductos();

// Procesar la acción solicitada
$accion = isset($_GET["action"]) ? $_GET["action"] : "";

switch ($accion) {
    case "obtener_todos":
        // Control 1: endpoint costoso, 30 consultas por minuto por IP.
        rl_aplicar_ip("catalogo_ip");
        $productos = $controladorProductos->obtenerTodos();
        echo json_encode($productos);
        break;
        
    case "obtener_activos":
        $productos = $controladorProductos->obtenerActivos();
        echo json_encode($productos);
        break;
        
    case "obtener_por_categoria":
        $productos = $controladorProductos->obtenerPorCategoria();
        echo json_encode($productos);
        break;
        
    case "obtener_por_id":
        $producto = $controladorProductos->obtenerPorId();
        echo json_encode($producto);
        break;
        
    case "buscar":
        $productos = $controladorProductos->buscar();
        echo json_encode($productos);
        break;
        
    case "crear":
        $resultado = $controladorProductos->crear();
        echo json_encode($resultado);
        break;
        
    case "actualizar":
        $resultado = $controladorProductos->actualizar();
        echo json_encode($resultado);
        break;
        
    case "actualizar_stock":
        $resultado = $controladorProductos->actualizarStock();
        echo json_encode($resultado);
        break;
        
    case "eliminar":
        $resultado = $controladorProductos->eliminar();
        echo json_encode($resultado);
        break;
        
    case "cambiar_estado":
        $resultado = $controladorProductos->cambiarEstado();
        echo json_encode($resultado);
        break;
        
    case "obtener_stock_bajo":
        $productos = $controladorProductos->obtenerStockBajo();
        echo json_encode($productos);
        break;
        
    case "aplicar_iva_global":
        $resultado = $controladorProductos->aplicarIVAGlobal();
        echo json_encode($resultado);
        break;
        
    default:
        echo json_encode(["error" => "Acción no válida."]);
        break;
}
?>
-- ---------------------------------------------------------------------------
-- Control 1 - Limitacion de tasa (Rate Limiting)
-- Rol: Desarrollo backend - Jairo Jhoel Ramirez
--
-- Tabla ligera de contadores por ventana de tiempo usada por
-- config/rate_limiter.php. El helper la crea automaticamente si no existe;
-- este script permite crearla de forma explicita durante el despliegue.
--
-- Uso:  mysql -u root natuclean < database/rate_limits.sql
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS tbl_rate_limits (
    clave           VARCHAR(190) NOT NULL COMMENT 'perfil:identificador (IP o usuario)',
    contador        INT UNSIGNED NOT NULL DEFAULT 0 COMMENT 'peticiones en la ventana actual',
    ventana_inicio  INT UNSIGNED NOT NULL COMMENT 'inicio de la ventana (UNIX timestamp)',
    actualizado_en  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (clave),
    KEY idx_ventana_inicio (ventana_inicio)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Limpieza manual de contadores vencidos (el helper tambien la hace de forma
-- oportunista en 1 de cada 50 peticiones):
-- DELETE FROM tbl_rate_limits WHERE ventana_inicio < UNIX_TIMESTAMP() - 3600;

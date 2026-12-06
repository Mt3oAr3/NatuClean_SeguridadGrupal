-- ---------------------------------------------------------------------------
-- Control 2 - Bloqueo por Anomalias y Monitoreo
-- Rol: Desarrollo backend - Kevin Bryan Parra
--
-- Extiende `tbl_usuarios` con contadores de intentos fallidos y bloqueo
-- temporal, y crea `tbl_bloqueos_anomalia` para rastrear anomalias por IP
-- o usuarios inexistentes (prevencion de fuerza bruta y enumeracion).
--
-- Nota: `config/anomaly_blocker.php` tambien verifica y aplica este esquema
-- automaticamente si aun no ha sido ejecutado manualmente.
--
-- Uso:  mysql -u root natuclean < database/anomaly_blocker.sql
-- ---------------------------------------------------------------------------

ALTER TABLE tbl_usuarios
    ADD COLUMN IF NOT EXISTS intentos_fallidos INT UNSIGNED NOT NULL DEFAULT 0
        COMMENT 'Intentos fallidos consecutivos de inicio de sesion',
    ADD COLUMN IF NOT EXISTS bloqueado_hasta INT UNSIGNED DEFAULT NULL
        COMMENT 'UNIX timestamp hasta el cual la cuenta permanece bloqueada',
    ADD COLUMN IF NOT EXISTS ultimo_intento_fallido INT UNSIGNED DEFAULT NULL
        COMMENT 'UNIX timestamp del ultimo intento fallido';

CREATE TABLE IF NOT EXISTS tbl_bloqueos_anomalia (
    clave           VARCHAR(190) NOT NULL COMMENT 'ip:<addr> o user:<username>',
    intentos        INT UNSIGNED NOT NULL DEFAULT 0 COMMENT 'fallos consecutivos acumulados',
    bloqueado_hasta INT UNSIGNED DEFAULT NULL COMMENT 'UNIX timestamp de fin de bloqueo',
    ultimo_intento  INT UNSIGNED NOT NULL COMMENT 'UNIX timestamp del ultimo fallo',
    actualizado_en  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (clave),
    KEY idx_bloqueado_hasta (bloqueado_hasta)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

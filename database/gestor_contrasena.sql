
-- ============================================================
-- Gestor de contraseñas v2 - Script de base de datos
-- Compatible con MySQL 8 / MariaDB 10.x
-- ============================================================

CREATE DATABASE IF NOT EXISTS gestor_contrasena
  CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;

USE gestor_contrasena;

-- Se borran primero las tablas hijas (por la llave foránea)
DROP TABLE IF EXISTS baul;
DROP TABLE IF EXISTS usuarios;

-- ---------------------------------------------------------------
-- Módulo de usuarios
-- clave_hash: hash bcrypt (60 caracteres), nunca la clave en claro
-- ---------------------------------------------------------------
CREATE TABLE usuarios (
  id_usuario     INT          NOT NULL AUTO_INCREMENT,
  nombre         VARCHAR(80) NOT NULL,
  correo         VARCHAR(100) NOT NULL,
  clave_hash     VARCHAR(100) NOT NULL,
  fecha_registro TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id_usuario),
  UNIQUE KEY uq_usuarios_correo (correo)
) ENGINE=InnoDB;

-- ---------------------------------------------------------------
-- Módulo de contraseñas (baúl)
-- clave: texto CIFRADO con Fernet/AES (no legible en la BD)
-- ---------------------------------------------------------------
CREATE TABLE baul (
  id_baul     INT          NOT NULL AUTO_INCREMENT,
  id_usuario INT           NOT NULL,
  Plataforma VARCHAR(80) NOT NULL,
  usuario     VARCHAR(80) NOT NULL,
  clave       VARCHAR(255) NOT NULL,
  PRIMARY KEY (id_baul),
  UNIQUE KEY uq_baul_plataforma_usuario (id_usuario, Plataforma, usuario),
  CONSTRAINT fk_baul_usuario FOREIGN KEY (id_usuario)
    REFERENCES usuarios (id_usuario)
    ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB;

-- ---------------------------------------------------------------
-- Datos iniciales: usuario administrador (correo admin@sena.edu.co, clave Admin123*)
-- Las claves de ejemplo del baúl se cargan con: python seed.py
-- ---------------------------------------------------------------
INSERT INTO usuarios (nombre, correo, clave_hash) VALUES
  ('Administrador', 'admin@sena.edu.co', '$2b$10$3k6ZmnRr1G0YEL8mdpbfh.4r8IE/gmkecy9dfoj2x41mAQVgc2Uaq');

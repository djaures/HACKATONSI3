-- Script SQL pour AI4BMI Secure
CREATE DATABASE IF NOT EXISTS ai4bmi_secure CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE ai4bmi_secure;

CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    role ENUM('admin','user') NOT NULL DEFAULT 'user'
);

-- Utilisateurs initiaux

INSERT INTO users (username, password_hash, role) VALUES
('admin', '$2b$12$yCIWF4sm0TzB/snu0OLSZ.IDFnGIR8EH6jLCuCwGgIJh3u98TLyCa', 'admin'),
('user', '$2b$12$iB8HE6Oye/YssMM/dTNf3.k3QeI5DxWDLT6fGaA8f3iS0yiqckGze', 'user')
ON DUPLICATE KEY UPDATE username=username;

-- Remplace PLACEHOLDERADMIN et PLACEHOLDERUSER par les vrais hash bcrypt

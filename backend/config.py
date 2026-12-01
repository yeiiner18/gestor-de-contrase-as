
"""
config.py - Configuración central del backend.
Lee las variables del archivo .env (ver .env.example) para no dejar
contraseñas ni llaves escritas dentro del código.
"""
import os
from dotenv import load_dotenv

load_dotenv()   # carga backend/.env

# Parámetros de conexión a MySQL / MariaDB
DB = {
    "host": os.getenv("DB_HOST", "localhost"),
    "port": int(os.getenv("DB_PORT", "3306")),
    "user": os.getenv("DB_USER", "root"),
    "password": os.getenv("DB_PASSWORD", "1234"),
    "database": os.getenv("DB_NAME", "gestor_contrasena"),
}

# Llave simétrica usada para cifrar/descifrar las claves del baúl
CLAVE_SECRETA = os.getenv("CLAVE_SECRETA", "")

# Orígenes que pueden consumir la API desde el navegador
CORS_ORIGINS = [o.strip() for o in os.getenv("CORS_ORIGINS", "*").split(",") if o.strip()]


"""
seguridad.py - Cifrado de las claves del baúl y hash de las claves de usuario.

* Claves del BAÚL -> cifrado REVERSIBLE (Fernet = AES-128-CBC + HMAC-SHA256).
  En la base de datos se guarda el texto cifrado; la API lo descifra para que
  el frontend pueda mostrarlo legible a su dueño.
* Claves de USUARIO -> hash bcrypt (de un solo sentido). Nunca se devuelven.
"""
import bcrypt
from cryptography.fernet import Fernet, InvalidToken

from config import CLAVE_SECRETA

if not CLAVE_SECRETA:
    raise RuntimeError(
        "Falta CLAVE_SECRETA en backend/.env. Genera una con: "
        'python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"'
    )

_fernet = Fernet(CLAVE_SECRETA.encode("utf-8"))


def encriptar(texto: str) -> str:
    """Texto plano -> token cifrado (cadena que se guarda en la BD)."""
    return _fernet.encrypt(texto.encode("utf-8")).decode("utf-8")


def desencriptar(token: str):
    """Token cifrado -> texto plano. Devuelve None si el dato no se puede leer."""
    try:
        return _fernet.decrypt(token.encode("utf-8")).decode("utf-8")
    except (InvalidToken, ValueError, AttributeError):
        return None


def hashear_clave(clave: str) -> str:
    """Hash bcrypt para la contraseña de acceso de un usuario."""
    return bcrypt.hashpw(clave.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verificar_clave(clave: str, hash_guardado: str) -> bool:
    """Compara una clave en texto plano contra su hash guardado."""
    return bcrypt.checkpw(clave.encode("utf-8"), hash_guardado.encode("utf-8"))

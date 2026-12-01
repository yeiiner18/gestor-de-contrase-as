
"""
seed.py - Carga datos de ejemplo en el baúl (con las claves CIFRADAS).
Uso (con el entorno virtual activo y la BD ya creada): python seed.py
"""
from database import cursor
from seguridad import encriptar

# (plataforma, usuario, clave) - datos de la versión anterior del proyecto
EJEMPLOS = [
    ("Sofia plus", "jose", "1234"),
    ("Sofia plus1", "jose1", "1234"),
    ("uniminuto", "tetris", "fff"),
    ("udemy", "Luis Soto", "123"),
    ("Facebook", "Santander Cantillo", "1234"),
    ("Git hub", "Josedmh", "1234"),
]

if __name__ == "__main__":
    with cursor(commit=True) as cur:
        cur.execute("SELECT id_usuario FROM usuarios ORDER BY id_usuario LIMIT 1")
        propietario = cur.fetchone()["id_usuario"]  # el administrador
        for plataforma, usuario, clave in EJEMPLOS:
            cur.execute(
                "INSERT IGNORE INTO baul (id_usuario, Plataforma, usuario, clave) "
                "VALUES (%s, %s, %s, %s)",
                (propietario, plataforma, usuario, encriptar(clave)),
            )
    print(f"Se cargaron {len(EJEMPLOS)} registros de ejemplo (cifrados).")

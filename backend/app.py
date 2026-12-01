
"""
Gestor de contraseñas - Backend (Flask + MySQL)
================================================
Módulos:
  1. Baúl de contraseñas (CRUD) -> las claves se guardan CIFRADAS en la BD y
                                     la API las devuelve LEGIBLES a la pantalla.
  2. Usuarios             (registro básico y consulta) -> la clave de acceso se
                                       guarda como hash bcrypt (nunca se devuelve).

Documentación interactiva (Swagger UI): http://127.0.0.1:5000/apidocs/
"""
import pymysql
from flasgger import Swagger
from flask import Flask, jsonify, request
from flask_cors import CORS
from werkzeug.exceptions import HTTPException

from config import CORS_ORIGINS
from database import cursor
from seguridad import desencriptar, encriptar, hashear_clave
from validaciones import validar_baul, validar_usuario

app = Flask(__name__)
app.json.ensure_ascii = False
app.json.sort_keys = False
CORS(app, origins=CORS_ORIGINS)

# ----------------------------------------------------------------------------
# Configuración de Swagger (flasgger)
# ----------------------------------------------------------------------------
PLANTILLA_SWAGGER = {
    "swagger": "2.0",
    "info": {
        "title": "API Gestor de contraseñas",
        "description": (
            "CRUD del baúl de contraseñas (claves cifradas en la BD) y registro "
            "básico de usuarios. Proyecto formativo ADSO - SENA."
        ),
        "version": "2.0.0",
    },
    "tags": [
        {"name": "Baúl", "description": "Módulo de contraseñas"},
        {"name": "Usuarios", "description": "Módulo de usuarios"},
    ],
}
app.config["SWAGGER"] = {"title": "API Gestor de contraseñas", "uiversion": 3}
Swagger(app, template=PLANTILLA_SWAGGER)


# ----------------------------------------------------------------------------
# Utilidades
# ----------------------------------------------------------------------------
def error(mensaje, codigo=400, errores=None):
    """Respuesta de error uniforme: {ok: false, mensaje, errores?}."""
    cuerpo = {"ok": False, "mensaje": mensaje}
    if errores:
        cuerpo["errores"] = errores
    return jsonify(cuerpo), codigo


def cuerpo_json():
    """Lee el JSON de la petición; devuelve {} si no llegó o es inválido."""
    datos = request.get_json(silent=True)
    return datos if isinstance(datos, dict) else {}


def conflicto(ex, mensaje_duplicado):
    """Traduce errores de integridad de MySQL a respuestas HTTP claras."""
    if ex.args and ex.args[0] == 1062:       # llave única repetida
        return error(mensaje_duplicado, 409)
    if ex.args and ex.args[0] == 1452:       # llave foránea inexistente
        return error("El usuario propietario no existe.", 404)
    raise ex


def baul_a_dict(fila):
    """Convierte una fila de la BD en el JSON del baúl (clave DESCIFRADA)."""
    return {
        "id_baul": fila["id_baul"],
        "Plataforma": fila["Plataforma"],
        "usuario": fila["usuario"],
        "clave": desencriptar(fila["clave"]),   # legible para el frontend
        "id_usuario": fila["id_usuario"],
        "propietario": fila["propietario"],
    }


def usuario_a_dict(fila):
    """Convierte una fila de usuarios en JSON (sin el hash de la clave)."""
    return {
        "id_usuario": fila["id_usuario"],
        "nombre": fila["nombre"],
        "correo": fila["correo"],
        "fecha_registro": fila["fecha_registro"].strftime("%Y-%m-%d %H:%M"),
        "total_claves": fila.get("total_claves", 0),
    }


SQL_BAUL = (
    "SELECT b.id_baul, b.Plataforma, b.usuario, b.clave, b.id_usuario, "
    "u.nombre AS propietario FROM baul b "
    "JOIN usuarios u ON u.id_usuario = b.id_usuario "
)

SQL_USUARIOS = (
    "SELECT u.id_usuario, u.nombre, u.correo, u.fecha_registro, "
    "COUNT(b.id_baul) AS total_claves FROM usuarios u "
    "LEFT JOIN baul b ON b.id_usuario = u.id_usuario "
)


# ----------------------------------------------------------------------------
# MÓDULO 1: BAÚL DE CONTRASEÑAS (CRUD)
# ----------------------------------------------------------------------------
@app.route("/", methods=["GET"])
def consulta_general():
    """
    Consulta general del baúl de contraseñas
    Devuelve todos los registros (con la clave descifrada). Se puede filtrar
    por propietario con ?id_usuario=1
    ---
    tags:
      - Baúl
    parameters:
      - name: id_usuario
        in: query
        required: false
        type: integer
        description: Filtra los registros de un usuario
    responses:
      200:
        description: Lista de registros del baúl
    """
    id_usuario = request.args.get("id_usuario", type=int)
    sql = SQL_BAUL + ("WHERE b.id_usuario = %s " if id_usuario else "") + "ORDER BY b.id_baul"
    with cursor() as cur:
        cur.execute(sql, (id_usuario,) if id_usuario else ())
        filas = cur.fetchall()
    return jsonify({"ok": True, "baul": [baul_a_dict(f) for f in filas],
                    "mensaje": "Baúl de contraseñas"})


@app.route("/consulta_individual/<int:codigo>", methods=["GET"])
def consulta_individual(codigo):
    """
    Consulta individual por ID
    ---
    tags:
      - Baúl
    parameters:
      - name: codigo
        in: path
        required: true
        type: integer
        example: 1
    responses:
      200:
        description: Registro encontrado
      404:
        description: Registro no encontrado
    """
    with cursor() as cur:
        cur.execute(SQL_BAUL + "WHERE b.id_baul = %s", (codigo,))   # consulta parametrizada
        fila = cur.fetchone()
    if not fila:
        return error("Registro no encontrado", 404)
    return jsonify({"ok": True, "baul": baul_a_dict(fila), "mensaje": "Registro encontrado"})


@app.route("/registro/", methods=["POST"])
def registro():
    """
    Registrar nueva contraseña en el baúl
    La clave se cifra antes de guardarse en la base de datos.
    ---
    tags:
      - Baúl
    parameters:
      - name: body
        in: body
        required: true
        schema:
          type: object
          required: [id_usuario, plataforma, usuario, clave]
          properties:
            id_usuario:
              type: integer
              example: 1
            plataforma:
              type: string
              example: GitHub
            usuario:
              type: string
              example: instructor_adso
            clave:
              type: string
              example: MiClave#2026
    responses:
      201:
        description: Registro agregado
      400:
        description: Datos inválidos
      409:
        description: Ya existe esa plataforma/usuario para el propietario
    """
    datos = cuerpo_json()
    errores = validar_baul(datos)
    if errores:
        return error("Datos inválidos", 400, errores)
    try:
        with cursor(commit=True) as cur:
            cur.execute(
                "INSERT INTO baul (id_usuario, Plataforma, usuario, clave) VALUES (%s, %s, %s, %s)",
                (int(datos["id_usuario"]), datos["plataforma"].strip(),
                 datos["usuario"].strip(), encriptar(str(datos["clave"]))),
            )
            nuevo_id = cur.lastrowid
    except pymysql.err.IntegrityError as ex:
        return conflicto(ex, "Ya existe esa plataforma y usuario para este propietario.")
    return jsonify({"ok": True, "id_baul": nuevo_id, "mensaje": "Registro agregado"}), 201


@app.route("/eliminar/<int:codigo>", methods=["DELETE"])
def eliminar(codigo):
    """
    Eliminar registro por ID
    ---
    tags:
      - Baúl
    parameters:
      - name: codigo
        in: path
        required: true
        type: integer
        example: 1
    responses:
      200:
        description: Registro eliminado
      404:
        description: Registro no encontrado
    """
    with cursor(commit=True) as cur:
        cur.execute("DELETE FROM baul WHERE id_baul = %s", (codigo,))
        borrados = cur.rowcount
    if not borrados:
        return error("Registro no encontrado", 404)
    return jsonify({"ok": True, "mensaje": "Eliminado"})


@app.route("/actualizar/<int:codigo>", methods=["PUT"])
def actualizar(codigo):
    """
    Actualizar registro por ID
    ---
    tags:
      - Baúl
    parameters:
      - name: codigo
        in: path
        required: true
        type: integer
        example: 1
      - name: body
        in: body
        required: true
        schema:
          type: object
          required: [id_usuario, plataforma, usuario, clave]
          properties:
            id_usuario:
              type: integer
              example: 1
            plataforma:
              type: string
              example: GitHub
            usuario:
              type: string
              example: instructor_adso
            clave:
              type: string
              example: NuevaClave#2026
    responses:
      200:
        description: Registro actualizado
      400:
        description: Datos inválidos
      404:
        description: Registro no encontrado
      409:
        description: Ya existe esa plataforma/usuario para el propietario
    """
    datos = cuerpo_json()
    errores = validar_baul(datos)
    if errores:
        return error("Datos inválidos", 400, errores)
    try:
        with cursor(commit=True) as cur:
            cur.execute(
                "UPDATE baul SET id_usuario = %s, Plataforma = %s, usuario = %s, clave = %s "
                "WHERE id_baul = %s",
                (int(datos["id_usuario"]), datos["plataforma"].strip(),
                 datos["usuario"].strip(), encriptar(str(datos["clave"])), codigo),
            )
            actualizados = cur.rowcount
    except pymysql.err.IntegrityError as ex:
        return conflicto(ex, "Ya existe esa plataforma y usuario para este propietario.")
    if not actualizados:
        return error("Registro no encontrado", 404)
    return jsonify({"ok": True, "mensaje": "Registro actualizado"})


# ----------------------------------------------------------------------------
# MÓDULO 2: USUARIOS (registro básico)
# ----------------------------------------------------------------------------
@app.route("/usuarios/registro", methods=["POST"])
def usuarios_registro():
    """
    Registrar un usuario nuevo
    La clave se guarda como hash bcrypt; nunca se devuelve.
    ---
    tags:
      - Usuarios
    parameters:
      - name: body
        in: body
        required: true
        schema:
          type: object
          required: [nombre, correo, clave]
          properties:
            nombre:
              type: string
              example: Maria Fernanda Lopez
            correo:
              type: string
              example: maria.lopez@sena.edu.co
            clave:
              type: string
              description: Mínimo 8 caracteres con mayúscula, minúscula y número
              example: Segura2026
    responses:
      201:
        description: Usuario registrado
      400:
        description: Datos inválidos
      409:
        description: El correo ya está registrado
    """
    datos = cuerpo_json()
    errores = validar_usuario(datos)
    if errores:
        return error("Datos inválidos", 400, errores)
    try:
        with cursor(commit=True) as cur:
            cur.execute(
                "INSERT INTO usuarios (nombre, correo, clave_hash) VALUES (%s, %s, %s)",
                (datos["nombre"].strip(), datos["correo"].strip().lower(),
                 hashear_clave(datos["clave"])),
            )
            nuevo_id = cur.lastrowid
    except pymysql.err.IntegrityError as ex:
        return conflicto(ex, "El correo ya está registrado.")
    return jsonify({"ok": True, "id_usuario": nuevo_id, "mensaje": "Usuario registrado"}), 201


@app.route("/usuarios", methods=["GET"])
def usuarios_listar():
    """
    Listar usuarios registrados
    ---
    tags:
      - Usuarios
    responses:
      200:
        description: Lista de usuarios con su total de claves guardadas
    """
    with cursor() as cur:
        cur.execute(SQL_USUARIOS + "GROUP BY u.id_usuario ORDER BY u.id_usuario")
        filas = cur.fetchall()
    return jsonify({"ok": True, "usuarios": [usuario_a_dict(f) for f in filas],
                    "mensaje": "Usuarios registrados"})


@app.route("/usuarios/<int:codigo>", methods=["GET"])
def usuarios_individual(codigo):
    """
    Consultar un usuario por ID
    ---
    tags:
      - Usuarios
    parameters:
      - name: codigo
        in: path
        required: true
        type: integer
        example: 1
    responses:
      200:
        description: Usuario encontrado
      404:
        description: Usuario no encontrado
    """
    with cursor() as cur:
        cur.execute(SQL_USUARIOS + "WHERE u.id_usuario = %s GROUP BY u.id_usuario", (codigo,))
        fila = cur.fetchone()
    if not fila:
        return error("Usuario no encontrado", 404)
    return jsonify({"ok": True, "usuario": usuario_a_dict(fila), "mensaje": "Usuario encontrado"})


# ----------------------------------------------------------------------------
# Manejo global de errores (siempre responde JSON)
# ----------------------------------------------------------------------------
@app.errorhandler(Exception)
def manejar_error(ex):
    if isinstance(ex, HTTPException):                       # 404, 405, etc.
        return error(ex.description, ex.code)
    if isinstance(ex, pymysql.err.OperationalError):       # BD apagada o credenciales malas
        app.logger.error("BD no disponible: %s", ex)
        return error("No hay conexión con la base de datos.", 503)
    app.logger.exception(ex)
    return error("Error interno del servidor.", 500)


if __name__ == "__main__":
    app.run(debug=True)

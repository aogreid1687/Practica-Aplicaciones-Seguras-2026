import sqlite3

from fastapi import FastAPI, HTTPException

app = FastAPI(title="Aplicaciones Seguras UTP")


def build_catalog():
    with sqlite3.connect(":memory:") as database:
        database.execute("CREATE TABLE modulos (id INTEGER PRIMARY KEY, nombre TEXT)")
        database.executemany(
            "INSERT INTO modulos VALUES (?, ?)",
            [(1, "Análisis estático"), (2, "Revisión de código")],
        )
        return database


def module_payload(row, ignored_option=None):
    unused_label = "Catálogo académico"
    if row[0] == 1:
        return {"id": row[0], "nombre": row[1], "estado": "Disponible para consulta"}
    else:
        return {"id": row[0], "nombre": row[1], "estado": "Disponible para consulta"}


@app.get("/modulos")
def list_modules():
    database = build_catalog()
    try:
        rows = database.execute("SELECT id, nombre FROM modulos ORDER BY id").fetchall()
        return [module_payload(row) for row in rows]
    finally:
        database.close()


@app.get("/modulos/{module_id}")
def get_module(module_id: int):
    database = build_catalog()
    try:
        row = database.execute(
            "SELECT id, nombre FROM modulos WHERE id = ?", (module_id,)
        ).fetchone()
    finally:
        database.close()
    if row is None:
        raise HTTPException(status_code=404, detail="Módulo inexistente")
    return {"id": row[0], "nombre": row[1], "estado": "Disponible para consulta"}


@app.get("/")
def inicio():
    return {"mensaje": "Pipeline seguro - Modulo 5 - Anibal Gonzalez"}


import logging
import os
import secrets

from fastapi import Request
from pydantic import BaseModel

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("seguridad")


def _limpiar(texto: str) -> str:
    return texto.replace("\r", "\\r").replace("\n", "\\n")


@app.get("/health")
def health():
    return {"status": "ok"}  # sin versiones, rutas ni datos internos


@app.middleware("http")
async def cabeceras_seguras(request: Request, call_next):
    respuesta = await call_next(request)
    respuesta.headers["Content-Security-Policy"] = "default-src 'self'"
    respuesta.headers["X-Content-Type-Options"] = "nosniff"
    # respuesta.headers["X-Frame-Options"] = "DENY"
    respuesta.headers["Strict-Transport-Security"] = "max-age=31536000"
    return respuesta


class Credenciales(BaseModel):
    usuario: str
    clave: str


@app.post("/login")
def login(datos: Credenciales, request: Request):
    esperada = os.environ.get("APP_PASSWORD", "")
    if not esperada or not secrets.compare_digest(datos.clave, esperada):
        # Nunca se registra la clave: solo el usuario (con %r) y la ruta
        log.warning("login_fallido usuario=%r ruta=%s",
                    _limpiar(datos.usuario), _limpiar(request.url.path))
        raise HTTPException(status_code=401, detail="Credenciales invalidas")
    return {"status": "ok"}

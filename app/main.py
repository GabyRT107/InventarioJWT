import os
from datetime import datetime, timedelta, timezone
from typing import Optional
import psycopg2
from psycopg2.extras import RealDictCursor
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Depends, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel
from jose import JWTError, jwt
from passlib.context import CryptContext

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(BASE_DIR, ".env"))
load_dotenv()

DATABASE_URL = os.getenv("DATABASE_URL")
SECRET_KEY = os.getenv("SECRET_KEY", "clave_secreta_super_segura_inventario_2026")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 480

app = FastAPI(title="Sistema de Inventario - Neon Cloud")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")


def get_db():
    if not DATABASE_URL:
        raise HTTPException(status_code=500, detail="Falta configurar DATABASE_URL en .env")
    return psycopg2.connect(DATABASE_URL, cursor_factory=RealDictCursor)


def inicializar_bd():
    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute("""
            CREATE TABLE IF NOT EXISTS usuarios (
                id_usuario SERIAL PRIMARY KEY,
                username VARCHAR(50) UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                rol VARCHAR(20) NOT NULL CHECK (rol IN ('administrador', 'almacenista'))
            );
            CREATE TABLE IF NOT EXISTS categorias (
                id_categoria SERIAL PRIMARY KEY,
                nombre VARCHAR(100) NOT NULL UNIQUE,
                descripcion TEXT
            );
            CREATE TABLE IF NOT EXISTS proveedores (
                id_proveedor SERIAL PRIMARY KEY,
                nombre_empresa VARCHAR(150) NOT NULL,
                contacto_nombre VARCHAR(100),
                telefono VARCHAR(20),
                email VARCHAR(100),
                direccion TEXT
            );
            CREATE TABLE IF NOT EXISTS productos (
                id_producto SERIAL PRIMARY KEY,
                codigo_barras VARCHAR(50) UNIQUE,
                nombre VARCHAR(150) NOT NULL,
                descripcion TEXT,
                id_categoria INT REFERENCES categorias(id_categoria) ON DELETE SET NULL,
                id_proveedor INT REFERENCES proveedores(id_proveedor) ON DELETE SET NULL,
                precio_compra NUMERIC(10, 2) NOT NULL DEFAULT 0.00,
                precio_venta NUMERIC(10, 2) NOT NULL DEFAULT 0.00,
                stock_actual INT NOT NULL DEFAULT 0 CHECK (stock_actual >= 0),
                stock_minimo INT NOT NULL DEFAULT 5 CHECK (stock_minimo >= 0),
                fecha_creacion TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS historial_inventario (
                id_movimiento SERIAL PRIMARY KEY,
                id_producto INT REFERENCES productos(id_producto) ON DELETE CASCADE,
                tipo_movimiento VARCHAR(10) CHECK (tipo_movimiento IN ('ENTRADA', 'SALIDA', 'AJUSTE')),
                cantidad INT NOT NULL CHECK (cantidad > 0),
                fecha_movimiento TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                motivo TEXT
            );
        """)
        cur.execute("""
            ALTER TABLE categorias ADD COLUMN IF NOT EXISTS descripcion TEXT;
            ALTER TABLE proveedores ADD COLUMN IF NOT EXISTS contacto_nombre VARCHAR(100);
            ALTER TABLE productos ADD COLUMN IF NOT EXISTS descripcion TEXT;
            ALTER TABLE productos ADD COLUMN IF NOT EXISTS fecha_creacion TIMESTAMP DEFAULT CURRENT_TIMESTAMP;
        """)
        conn.commit()
        cur.close()
        conn.close()
    except Exception as e:
        print("Error inicializando tablas en Neon:", e)


inicializar_bd()


# --- MODELOS ---
class UsuarioRegistro(BaseModel):
    username: str
    password: str
    rol: str


class CategoriaCreate(BaseModel):
    nombre: str
    descripcion: Optional[str] = None


class ProveedorCreate(BaseModel):
    nombre_empresa: str
    contacto_nombre: Optional[str] = None
    telefono: Optional[str] = None
    email: Optional[str] = None
    direccion: Optional[str] = None


class ProductoCreate(BaseModel):
    codigo_barras: Optional[str] = None
    nombre: str
    descripcion: Optional[str] = None
    id_categoria: Optional[int] = None
    id_proveedor: Optional[int] = None
    precio_compra: float = 0.0
    precio_venta: float = 0.0
    stock_actual: int = 0
    stock_minimo: int = 5


class ProductoUpdate(BaseModel):
    codigo_barras: Optional[str] = None
    nombre: Optional[str] = None
    descripcion: Optional[str] = None
    id_categoria: Optional[int] = None
    id_proveedor: Optional[int] = None
    precio_compra: Optional[float] = None
    precio_venta: Optional[float] = None
    stock_actual: Optional[int] = None
    stock_minimo: Optional[int] = None


class MovimientoCreate(BaseModel):
    id_producto: int
    tipo_movimiento: str
    cantidad: int
    motivo: Optional[str] = None


# --- FUNCIONES JWT Y ROLES ---
def crear_token(data: dict):
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


def obtener_usuario_actual(token: str = Depends(oauth2_scheme)):
    credenciales_exc = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Token inválido o expirado",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        rol: str = payload.get("rol")
        if username is None or rol is None:
            raise credenciales_exc
        return {"username": username, "rol": rol}
    except JWTError:
        raise credenciales_exc


def solo_administrador(usuario: dict = Depends(obtener_usuario_actual)):
    if usuario["rol"] != "administrador":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Acceso denegado. Se requiere rol: administrador",
        )
    return usuario


# --- ENDPOINTS DE AUTENTICACIÓN ---
@app.post("/auth/registro")
def registrar_usuario(user: UsuarioRegistro):
    if user.rol not in ["administrador", "almacenista"]:
        raise HTTPException(status_code=400, detail="Rol inválido")
    conn = get_db()
    cur = conn.cursor()
    try:
        hashed = pwd_context.hash(user.password)
        cur.execute(
            "INSERT INTO usuarios (username, password_hash, rol) VALUES (%s, %s, %s) RETURNING id_usuario, username, rol",
            (user.username, hashed, user.rol),
        )
        nuevo = cur.fetchone()
        conn.commit()
        return {"mensaje": "Usuario registrado", "usuario": nuevo}
    except psycopg2.IntegrityError:
        conn.rollback()
        raise HTTPException(status_code=400, detail="El nombre de usuario ya existe")
    finally:
        cur.close()
        conn.close()


@app.post("/auth/login")
def login(form_data: OAuth2PasswordRequestForm = Depends()):
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM usuarios WHERE username = %s", (form_data.username,))
    db_user = cur.fetchone()
    cur.close()
    conn.close()

    if not db_user or not pwd_context.verify(form_data.password, db_user["password_hash"]):
        raise HTTPException(status_code=401, detail="Usuario o contraseña incorrectos")

    token = crear_token({"sub": db_user["username"], "rol": db_user["rol"]})
    return {
        "access_token": token,
        "token_type": "bearer",
        "username": db_user["username"],
        "rol": db_user["rol"],
    }


# --- ENDPOINTS DE CATEGORÍAS Y PROVEEDORES ---
@app.get("/categorias")
def listar_categorias(usuario: dict = Depends(obtener_usuario_actual)):
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM categorias ORDER BY nombre ASC")
    categorias = cur.fetchall()
    cur.close()
    conn.close()
    return {"categorias": categorias}


@app.post("/categorias")
def crear_categoria(cat: CategoriaCreate, admin: dict = Depends(solo_administrador)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            "INSERT INTO categorias (nombre, descripcion) VALUES (%s, %s) RETURNING id_categoria",
            (cat.nombre.strip(), cat.descripcion),
        )
        nuevo_id = cur.fetchone()["id_categoria"]
        conn.commit()
        return {"mensaje": "Categoría creada", "id_categoria": nuevo_id}
    except psycopg2.IntegrityError:
        conn.rollback()
        raise HTTPException(status_code=400, detail="Esa categoría ya existe")
    finally:
        cur.close()
        conn.close()


@app.get("/proveedores")
def listar_proveedores(usuario: dict = Depends(obtener_usuario_actual)):
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM proveedores ORDER BY nombre_empresa ASC")
    proveedores = cur.fetchall()
    cur.close()
    conn.close()
    return {"proveedores": proveedores}


@app.post("/proveedores")
def crear_proveedor(prov: ProveedorCreate, admin: dict = Depends(solo_administrador)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            INSERT INTO proveedores (nombre_empresa, contacto_nombre, telefono, email, direccion)
            VALUES (%s, %s, %s, %s, %s)
            RETURNING id_proveedor
            """,
            (
                prov.nombre_empresa.strip(),
                prov.contacto_nombre,
                prov.telefono,
                prov.email,
                prov.direccion,
            ),
        )
        nuevo_id = cur.fetchone()["id_proveedor"]
        conn.commit()
        return {"mensaje": "Proveedor registrado", "id_proveedor": nuevo_id}
    except psycopg2.IntegrityError:
        conn.rollback()
        raise HTTPException(status_code=400, detail="No se pudo registrar el proveedor")
    finally:
        cur.close()
        conn.close()


# --- ENDPOINTS DE INVENTARIO Y MOVIMIENTOS ---
@app.get("/productos")
def listar_productos(usuario: dict = Depends(obtener_usuario_actual)):
    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        SELECT p.id_producto, p.codigo_barras, p.nombre AS producto, p.descripcion,
               c.nombre AS categoria, pr.nombre_empresa AS proveedor,
               p.precio_compra, p.precio_venta, p.stock_actual, p.stock_minimo,
               p.fecha_creacion,
               um.tipo_movimiento AS ultimo_movimiento
        FROM productos p
        LEFT JOIN categorias c ON p.id_categoria = c.id_categoria
        LEFT JOIN proveedores pr ON p.id_proveedor = pr.id_proveedor
        LEFT JOIN LATERAL (
            SELECT h.tipo_movimiento
            FROM historial_inventario h
            WHERE h.id_producto = p.id_producto
            ORDER BY h.fecha_movimiento DESC, h.id_movimiento DESC
            LIMIT 1
        ) um ON TRUE
        ORDER BY p.id_producto ASC
    """)
    productos = cur.fetchall()
    cur.close()
    conn.close()
    return {"productos": productos}


@app.get("/productos/alertas")
def alertas_stock(usuario: dict = Depends(obtener_usuario_actual)):
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM productos WHERE stock_actual <= stock_minimo ORDER BY id_producto ASC")
    alertas = cur.fetchall()
    cur.close()
    conn.close()
    return {"alertas_stock": alertas}


@app.post("/productos")
def crear_producto(prod: ProductoCreate, admin: dict = Depends(solo_administrador)):
    conn = get_db()
    cur = conn.cursor()
    try:
        codigo = prod.codigo_barras.strip() if prod.codigo_barras else None
        cur.execute(
            """
            INSERT INTO productos (
                codigo_barras, nombre, descripcion, id_categoria, id_proveedor,
                precio_compra, precio_venta, stock_actual, stock_minimo
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            RETURNING id_producto
            """,
            (
                codigo,
                prod.nombre.strip(),
                prod.descripcion,
                prod.id_categoria,
                prod.id_proveedor,
                prod.precio_compra,
                prod.precio_venta,
                prod.stock_actual,
                prod.stock_minimo,
            ),
        )
        nuevo_id = cur.fetchone()["id_producto"]
        conn.commit()
        return {"mensaje": "Producto creado", "id_producto": nuevo_id}
    except psycopg2.IntegrityError:
        conn.rollback()
        raise HTTPException(status_code=400, detail="El código de barras ya existe o los datos son inválidos")
    finally:
        cur.close()
        conn.close()


@app.put("/productos/{id_producto}")
def actualizar_producto(
    id_producto: int,
    prod: ProductoUpdate,
    admin: dict = Depends(solo_administrador),
):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT * FROM productos WHERE id_producto = %s", (id_producto,))
        actual = cur.fetchone()
        if not actual:
            raise HTTPException(status_code=404, detail="Producto no encontrado")

        codigo = prod.codigo_barras.strip() if prod.codigo_barras is not None and prod.codigo_barras.strip() else actual["codigo_barras"]
        nombre = prod.nombre.strip() if prod.nombre is not None and prod.nombre.strip() else actual["nombre"]
        descripcion = prod.descripcion if prod.descripcion is not None else actual["descripcion"]
        id_categoria = prod.id_categoria if prod.id_categoria is not None else actual["id_categoria"]
        id_proveedor = prod.id_proveedor if prod.id_proveedor is not None else actual["id_proveedor"]
        precio_compra = prod.precio_compra if prod.precio_compra is not None else actual["precio_compra"]
        precio_venta = prod.precio_venta if prod.precio_venta is not None else actual["precio_venta"]
        stock_actual = prod.stock_actual if prod.stock_actual is not None else actual["stock_actual"]
        stock_minimo = prod.stock_minimo if prod.stock_minimo is not None else actual["stock_minimo"]

        if stock_actual < 0 or stock_minimo < 0:
            raise HTTPException(status_code=400, detail="El stock no puede ser negativo")

        cur.execute(
            """
            UPDATE productos
            SET codigo_barras = %s,
                nombre = %s,
                descripcion = %s,
                id_categoria = %s,
                id_proveedor = %s,
                precio_compra = %s,
                precio_venta = %s,
                stock_actual = %s,
                stock_minimo = %s
            WHERE id_producto = %s
            RETURNING id_producto, nombre, codigo_barras, precio_compra, precio_venta, stock_actual, stock_minimo
            """,
            (
                codigo,
                nombre,
                descripcion,
                id_categoria,
                id_proveedor,
                precio_compra,
                precio_venta,
                stock_actual,
                stock_minimo,
                id_producto,
            ),
        )
        actualizado = cur.fetchone()
        conn.commit()
        return {"mensaje": "Producto actualizado correctamente", "producto": actualizado}
    except HTTPException:
        conn.rollback()
        raise
    except psycopg2.IntegrityError:
        conn.rollback()
        raise HTTPException(status_code=400, detail="El código de barras ya está en uso o los datos son inválidos")
    finally:
        cur.close()
        conn.close()


@app.delete("/productos/{id_producto}")
def eliminar_producto(id_producto: int, admin: dict = Depends(solo_administrador)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT id_producto, nombre FROM productos WHERE id_producto = %s", (id_producto,))
        prod = cur.fetchone()
        if not prod:
            raise HTTPException(status_code=404, detail="Producto no encontrado")

        cur.execute("DELETE FROM historial_inventario WHERE id_producto = %s", (id_producto,))
        cur.execute("DELETE FROM productos WHERE id_producto = %s", (id_producto,))
        conn.commit()
        return {"mensaje": f"Producto '{prod['nombre']}' eliminado correctamente"}
    except HTTPException:
        conn.rollback()
        raise
    except psycopg2.Error as e:
        conn.rollback()
        raise HTTPException(status_code=400, detail=f"Error al eliminar el producto: {str(e)}")
    finally:
        cur.close()
        conn.close()


@app.get("/movimientos")
def listar_movimientos(usuario: dict = Depends(obtener_usuario_actual)):
    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        SELECT m.id_movimiento, m.id_producto, p.nombre AS producto, p.codigo_barras,
               m.tipo_movimiento, m.cantidad, m.motivo, m.fecha_movimiento
        FROM historial_inventario m
        LEFT JOIN productos p ON m.id_producto = p.id_producto
        ORDER BY m.fecha_movimiento DESC, m.id_movimiento DESC
    """)
    movimientos = cur.fetchall()
    cur.close()
    conn.close()
    return {"movimientos": movimientos}


@app.post("/movimientos")
def registrar_movimiento(mov: MovimientoCreate, usuario: dict = Depends(obtener_usuario_actual)):
    if mov.tipo_movimiento not in ["ENTRADA", "SALIDA", "AJUSTE"]:
        raise HTTPException(status_code=400, detail="Tipo de movimiento inválido")
    if mov.cantidad <= 0:
        raise HTTPException(status_code=400, detail="La cantidad debe ser mayor a 0")

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT id_producto FROM productos WHERE id_producto = %s", (mov.id_producto,))
        if not cur.fetchone():
            raise HTTPException(status_code=404, detail="Producto no encontrado")

        cur.execute(
            """
            INSERT INTO historial_inventario (id_producto, tipo_movimiento, cantidad, motivo)
            VALUES (%s, %s, %s, %s)
            """,
            (mov.id_producto, mov.tipo_movimiento, mov.cantidad, mov.motivo),
        )

        cur.execute("SELECT stock_actual FROM productos WHERE id_producto = %s", (mov.id_producto,))
        stock_actual = cur.fetchone()["stock_actual"]
        conn.commit()
        return {"mensaje": "Movimiento registrado", "stock_actual": stock_actual}
    except HTTPException:
        conn.rollback()
        raise
    except psycopg2.Error as e:
        conn.rollback()
        raise HTTPException(status_code=400, detail=e.pgerror.splitlines()[0] if e.pgerror else str(e))
    finally:
        cur.close()
        conn.close()


@app.get("/")
def ir_al_panel():
    return RedirectResponse(url="/app/")


app.mount("/app", StaticFiles(directory=os.path.join(BASE_DIR, "static"), html=True), name="static")
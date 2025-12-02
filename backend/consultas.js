import pkg from "pg";
const { Pool } = pkg;
import bcrypt from "bcryptjs";
import dotenv from "dotenv";
dotenv.config();

const pool = new Pool({
  host: process.env.DB_HOST,
  port: Number(process.env.DB_PORT || 5432),
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME,
  allowExitOnIdle: true,
});

// Registrar usuario (retorna usuario creado sin password)
export const registrarUsuario = async ({
  email,
  password,
  rol = null,
  lenguage = null,
}) => {
  // Encriptar password
  const passwordEncriptada = bcrypt.hashSync(password, 10);

  const consulta = `
    INSERT INTO usuarios (email, password, rol, lenguage)
    VALUES ($1, $2, $3, $4)
    RETURNING id, email, rol, lenguage
  `;
  const values = [email, passwordEncriptada, rol, lenguage];

  const { rows } = await pool.query(consulta, values);
  return rows[0];
};

// Verificar credenciales en login
export const verificarCredenciales = async (email, password) => {
  const consulta = "SELECT * FROM usuarios WHERE email = $1";
  const { rows, rowCount } = await pool.query(consulta, [email]);

  if (!rowCount) throw { code: 404, message: "Usuario no existe" };

  const usuario = rows[0];

  const passwordValida = bcrypt.compareSync(password, usuario.password);
  if (!passwordValida) throw { code: 401, message: "Contraseña incorrecta" };

  // retornamos el usuario (con password en DB) 
  return usuario;
};

// Obtener usuario público por email
export const obtenerUsuarioPorEmail = async (email) => {
  const consulta =
    "SELECT id, email, rol, lenguage FROM usuarios WHERE email = $1";
  const { rows, rowCount } = await pool.query(consulta, [email]);
  if (!rowCount) throw { code: 404, message: "Usuario no encontrado" };
  return rows[0];
};

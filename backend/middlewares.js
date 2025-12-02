// middlewares.js
import jwt from "jsonwebtoken";
import dotenv from "dotenv";
dotenv.config();

export const logger = (req, res, next) => {
  console.log(`>> ${new Date().toISOString()} - ${req.method} ${req.originalUrl}`);
  next();
};

export const verificarCredencialesMiddleware = (req, res, next) => {
  const { email, password } = req.body;

  if (!email || !password) {
    return res.status(400).json({ message: "Faltan credenciales: email y/o password" });
  }

  next();
};

// Token correcto: 
export const validarToken = (req, res, next) => {
  try {
    const header = req.headers.authorization;

    if (!header) {
      return res.status(401).json({ message: "Authorization header faltante" });
    }

    if (!header.startsWith("Bearer ")) {
      return res.status(401).json({ message: "Formato Authorization inválido" });
    }

    const token = header.split(" ")[1]; 
    const payload = jwt.verify(token, process.env.JWT_SECRET);

    req.email = payload.email;
    next();

  } catch (error) {
    console.error("Error en validarToken:", error);
    return res.status(401).json({ message: "Token inválido o expirado" });
  }
};

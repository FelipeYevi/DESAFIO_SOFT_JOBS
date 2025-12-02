import express from "express";
import cors from "cors";
import jwt from "jsonwebtoken";
import dotenv from "dotenv";
dotenv.config();

import {
  registrarUsuario,
  verificarCredenciales,
  obtenerUsuarioPorEmail,
} from "./consultas.js";
import {
  logger,
  verificarCredencialesMiddleware,
  validarToken,
} from "./middlewares.js";

const app = express();
app.use(cors());
app.use(express.json());
app.use(logger);

//  POST /usuarios (REGISTRO)
app.post("/usuarios", verificarCredencialesMiddleware, async (req, res) => {
  try {
    const { email, password, rol, lenguage } = req.body;

    const nuevoUsuario = await registrarUsuario({
      email,
      password,
      rol,
      lenguage,
    });
    return res.status(201).json(nuevoUsuario);
  } catch (error) {
    console.error("Error POST /usuarios:", error);
    return res
      .status(typeof error.code === "number" ? error.code : 500)
      .json({ message: error.message || "Error interno" });
  }
});

//  POST /login

app.post("/login", verificarCredencialesMiddleware, async (req, res) => {
  try {
    const { email, password } = req.body;

    // Valida usuario + password
    await verificarCredenciales(email, password);

    // Crea token
    const token = jwt.sign({ email }, process.env.JWT_SECRET, {
      expiresIn: "1h",
    });

    return res.send(token);
  } catch (error) {
    console.error("Error POST /login:", error);
    return res
      .status(typeof error.code === "number" ? error.code : 400)
      .json({ message: error.message || "Error en login" });
  }
});

//  GET /usuarios (DATOS DEL PERFIL)
app.get("/usuarios", validarToken, async (req, res) => {
  try {
    const usuario = await obtenerUsuarioPorEmail(req.email);
    return res.json(usuario);
  } catch (error) {
    console.error("Error GET /usuarios:", error);
    return res
      .status(typeof error.code === "number" ? error.code : 500)
      .json({ message: error.message || "Error al obtener usuario" });
  }
});

const port = process.env.PORT || 3000;
app.listen(port, () => console.log(` Servidor en http://localhost:${port}`));

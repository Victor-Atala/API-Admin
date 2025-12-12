require('dotenv').config();
const express = require('express');
const cors = require('cors');
const connectDB = require('./src/infrastructure/config/database');
const authRoutes = require('./src/infrastructure/web/routes/authRoutes');

const app = express();
const PORT = process.env.PORT || 3000;

// Conectar a la base de datos
connectDB();

// Middlewares
app.use(cors());
app.use(express.json());

// Rutas
app.use('/api/auth', authRoutes);

// Ruta de salud
app.get('/health', (req, res) => {
  res.json({ status: 'OK', message: 'Auth Service running' });
});

// Manejo de errores
app.use((error, req, res, next) => {
  console.error(error);
  res.status(500).json({ error: 'Error interno del servidor' });
});

app.listen(PORT, () => {
  console.log(`Auth Microservice running on port ${PORT}`);
});
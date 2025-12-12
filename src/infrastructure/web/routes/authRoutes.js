const express = require('express');
const router = express.Router();
const UserRepositoryMongo = require('../../persistence/UserRepositoryMongo');
const authService = require('../../security/jwt');
const AuthController = require('../controllers/AuthController');
const { authenticateToken } = require('../middlewares/authMiddleware');

const userRepository = new UserRepositoryMongo();
const authController = new AuthController(userRepository, authService);

// Rutas públicas
router.post('/register', authController.register);
router.post('/login', authController.login);
router.post('/validate-password', authController.validatePassword);
router.get('/generate-password', authController.generatePassword);

// Rutas protegidas
router.get('/profile', authenticateToken, authController.profile);

module.exports = router;
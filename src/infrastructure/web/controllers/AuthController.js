const RegisterUser = require('../../../application/use-cases/RegisterUser');
const LoginUser = require('../../../application/use-cases/LoginUser');
const PasswordValidator = require('../../../domain/services/PasswordValidator');

class AuthController {
  constructor(userRepository, authService) {
    this.registerUser = new RegisterUser(userRepository, authService);
    this.loginUser = new LoginUser(userRepository, authService);
    this.passwordValidator = new PasswordValidator();
  }

  register = async (req, res) => {
    try {
      const { username, password, email } = req.body;

      // Validar campos requeridos
      if (!username || !password || !email) {
        return res.status(400).json({
          error: 'username, password y email son requeridos'
        });
      }

      const result = await this.registerUser.execute({
        username,
        password,
        email
      });

      res.status(201).json({
        message: 'Usuario registrado exitosamente',
        user: {
          id: result.user._id || result.user.id,
          username: result.user.username,
          email: result.user.email
        },
        security: {
          passwordStrength: result.passwordStrength.level,
          entropy: result.passwordStrength.entropy,
          estimatedCrackTime: result.passwordStrength.crackTime
        }
      });
    } catch (error) {
      try {
        const errorData = JSON.parse(error.message);
        res.status(400).json({
          error: errorData.message,
          details: errorData
        });
      } catch {
        res.status(400).json({ error: error.message });
      }
    }
  }

  login = async (req, res) => {
    try {
      const { username, password } = req.body;

      if (!username || !password) {
        return res.status(400).json({
          error: 'username y password son requeridos'
        });
      }

      const result = await this.loginUser.execute(username, password);

      res.json({
        message: 'Login exitoso',
        token: result.token,
        user: result.user,
        expiresIn: '24 horas'
      });
    } catch (error) {
      res.status(401).json({ error: error.message });
    }
  }

  validatePassword = async (req, res) => {
    try {
      const { password } = req.body;

      if (!password) {
        return res.status(400).json({ error: 'La contraseña es requerida' });
      }

      const validation = this.passwordValidator.validate(password);
      
      res.json({
        isValid: validation.isValid,
        strength: validation.strength,
        score: validation.score,
        entropy: validation.entropy,
        crackTime: validation.crackTime,
        errors: validation.errors,
        suggestions: validation.suggestions,
        analysis: {
          length: validation.analysis.length,
          characterSets: {
            lower: validation.analysis.hasLower,
            upper: validation.analysis.hasUpper,
            numbers: validation.analysis.hasNumbers,
            symbols: validation.analysis.hasSymbols
          },
          uniqueChars: validation.analysis.uniqueChars,
          sequentialPatterns: validation.analysis.sequentialChars,
          repeatedPatterns: validation.analysis.repeatedChars
        }
      });
    } catch (error) {
      res.status(400).json({ error: error.message });
    }
  }

  generatePassword = async (req, res) => {
    try {
      const { type = 'strong', length = 16 } = req.query;

      let strongPassword;
      if (type === 'memorable') {
        strongPassword = this.passwordValidator.generateMemorablePassword();
      } else {
        strongPassword = this.passwordValidator.generateStrongPassword(parseInt(length));
      }

      const validation = this.passwordValidator.validate(strongPassword);

      res.json({
        password: strongPassword,
        type: type,
        strength: validation.strength,
        score: validation.score,
        entropy: validation.entropy,
        crackTime: validation.crackTime,
        length: strongPassword.length
      });
    } catch (error) {
      res.status(500).json({ error: error.message });
    }
  }

  profile = async (req, res) => {
    try {
      const UserRepositoryMongo = require('../../persistence/UserRepositoryMongo');
      const userRepository = new UserRepositoryMongo();
      const user = await userRepository.findById(req.user.id);

      if (!user) {
        return res.status(404).json({ error: 'Usuario no encontrado' });
      }

      res.json({
        user: {
          id: user._id || user.id,
          username: user.username,
          email: user.email,
          createdAt: user.createdAt
        }
      });
    } catch (error) {
      res.status(500).json({ error: error.message });
    }
  }
}

module.exports = AuthController;

const PasswordValidator = require('../../domain/services/PasswordValidator');

class RegisterUser {
  constructor(userRepository, authService) {
    this.userRepository = userRepository;
    this.authService = authService;
    this.passwordValidator = new PasswordValidator();
  }

  async execute(userData) {
    const { password } = userData;

    // Validar fortaleza de la contraseña ANTES de cualquier otra validación
    const passwordValidation = this.passwordValidator.validate(password);
    
    if (!passwordValidation.isValid) {
      const errorDetails = {
        message: 'La contraseña no cumple con los requisitos de seguridad',
        errors: passwordValidation.errors,
        suggestions: passwordValidation.suggestions,
        strength: passwordValidation.strength,
        entropy: passwordValidation.entropy,
        crackTime: passwordValidation.crackTime
      };
      throw new Error(JSON.stringify(errorDetails));
    }

    // Validar que el usuario no exista
    const existingUserByUsername = await this.userRepository.findByUsername(userData.username);
    if (existingUserByUsername) {
      throw new Error('El nombre de usuario ya está en uso');
    }

    const existingUserByEmail = await this.userRepository.findByEmail(userData.email);
    if (existingUserByEmail) {
      throw new Error('El correo electrónico ya está registrado');
    }

    // Crear usuario
    const User = require('../../domain/entities/User');
    const user = new User(userData);
    
    const validationErrors = user.validate();
    if (validationErrors.length > 0) {
      throw new Error(`Errores de validación: ${validationErrors.join(', ')}`);
    }

    // Hash password
    user.password = await this.authService.hashPassword(password);

    // Guardar usuario
    const savedUser = await this.userRepository.save(user);
    
    return {
      user: savedUser,
      passwordStrength: {
        level: passwordValidation.strength,
        score: passwordValidation.score,
        entropy: passwordValidation.entropy,
        crackTime: passwordValidation.crackTime
      }
    };
  }
}

module.exports = RegisterUser;
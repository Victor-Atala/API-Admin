class LoginUser {
  constructor(userRepository, authService) {
    this.userRepository = userRepository;
    this.authService = authService;
  }

  async execute(username, password) {
    // Buscar usuario solo por username
    const user = await this.userRepository.findByUsername(username);

    if (!user) {
      throw new Error('Usuario no encontrado');
    }

    // Verificar contraseña
    const isPasswordValid = await this.authService.comparePassword(password, user.password);
    if (!isPasswordValid) {
      throw new Error('Contraseña incorrecta');
    }

    // Generar token
    const token = this.authService.generateToken({
      id: user._id || user.id,
      username: user.username,
      email: user.email
    });

    return {
      token,
      user: {
        id: user._id || user.id,
        username: user.username,
        email: user.email
      }
    };
  }
}

module.exports = LoginUser;

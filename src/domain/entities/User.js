class User {
  constructor({ 
    username, 
    password, 
    email 
  }) {
    this.username = username;
    this.password = password;
    this.email = email;
    this.createdAt = new Date();
  }

  validate() {
    const errors = [];

    if (!this.username || this.username.length < 5) {
      errors.push('El usuario debe tener al menos 5 caracteres');
    }

    if (!this.password || this.password.length < 6) {
      errors.push('La contraseña debe tener al menos 6 caracteres');
    }

    if (!this.email || !this.isValidEmail(this.email)) {
      errors.push('El correo electrónico no es válido');
    }

    return errors;
  }

  isValidEmail(email) {
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    return emailRegex.test(email);
  }
}

module.exports = User;

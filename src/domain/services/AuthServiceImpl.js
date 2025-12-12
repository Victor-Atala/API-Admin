const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const AuthService = require('../ports/AuthService');

class AuthServiceImpl extends AuthService {
  constructor(jwtSecret) {
    super();
    this.jwtSecret = jwtSecret;
  }

  async hashPassword(password) {
    const saltRounds = 10;
    return await bcrypt.hash(password, saltRounds);
  }

  async comparePassword(password, hashedPassword) {
    return await bcrypt.compare(password, hashedPassword);
  }

  generateToken(payload) {
    return jwt.sign(payload, this.jwtSecret, { expiresIn: '24h' });
  }

  verifyToken(token) {
    try {
      return jwt.verify(token, this.jwtSecret);
    } catch (error) {
      throw new Error('Token inválido');
    }
  }
}

module.exports = AuthServiceImpl;
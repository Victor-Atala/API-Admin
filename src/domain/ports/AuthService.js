class AuthService {
  async hashPassword(password) {
    throw new Error('Method not implemented');
  }

  async comparePassword(password, hashedPassword) {
    throw new Error('Method not implemented');
  }

  generateToken(payload) {
    throw new Error('Method not implemented');
  }

  verifyToken(token) {
    throw new Error('Method not implemented');
  }
}

module.exports = AuthService;
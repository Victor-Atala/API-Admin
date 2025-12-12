const AuthServiceImpl = require('../../domain/services/AuthServiceImpl');

const authService = new AuthServiceImpl(process.env.JWT_SECRET || 'secret-key');

module.exports = authService;
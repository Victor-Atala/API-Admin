const mongoose = require('mongoose');
const UserRepository = require('../../domain/ports/UserRepository');

const userSchema = new mongoose.Schema({
  username: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  email: { type: String, required: true, unique: true },
  createdAt: { type: Date, default: Date.now }
});

const UserModel = mongoose.model('User', userSchema);

class UserRepositoryMongo extends UserRepository {
  async save(user) {
    const userModel = new UserModel(user);
    return await userModel.save();
  }

  async findByUsername(username) {
    return await UserModel.findOne({ username });
  }

  // Ya no se usa buscar por email en login,
  // pero lo dejamos opcional por si se necesita en registro o validaciones
  async findByEmail(email) {
    return await UserModel.findOne({ email });
  }

  async findById(id) {
    return await UserModel.findById(id);
  }
}

module.exports = UserRepositoryMongo;

class PasswordValidator {
  constructor() {
    // Caracteres por conjunto (en bits de entropía por carácter)
    this.charSets = {
      lower: { chars: 'abcdefghijklmnopqrstuvwxyz', bits: 4.7 },      // 26 chars ≈ 4.7 bits
      upper: { chars: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', bits: 4.7 },      // 26 chars ≈ 4.7 bits  
      numbers: { chars: '0123456789', bits: 3.32 },                   // 10 chars ≈ 3.32 bits
      symbols: { chars: '!@#$%^&*()_+-=[]{}|;:,.<>?', bits: 5.0 }     // ~30 chars ≈ 5.0 bits
    };
  }

  validate(password) {
    const analysis = this.analyzePassword(password);
    const entropy = this.calculateEntropy(password);
    const strength = this.calculateStrength(entropy);
    const crackTime = this.estimateCrackTime(entropy);
    
    const errors = this.getValidationErrors(password, analysis);
    const suggestions = this.getSuggestions(analysis, entropy);

    return {
      isValid: errors.length === 0,
      entropy: Math.round(entropy * 100) / 100,
      strength: strength.level,
      score: strength.score,
      crackTime: crackTime,
      analysis: analysis,
      errors,
      suggestions
    };
  }

  analyzePassword(password) {
    const analysis = {
      length: password.length,
      hasLower: false,
      hasUpper: false,
      hasNumbers: false,
      hasSymbols: false,
      charSetSize: 0,
      uniqueChars: new Set(password).size,
      sequentialChars: this.countSequentialChars(password),
      repeatedChars: this.countRepeatedChars(password),
      commonPatterns: this.checkCommonPatterns(password)
    };

    // Analizar tipos de caracteres presentes
    for (const char of password) {
      if (this.charSets.lower.chars.includes(char)) analysis.hasLower = true;
      else if (this.charSets.upper.chars.includes(char)) analysis.hasUpper = true;
      else if (this.charSets.numbers.chars.includes(char)) analysis.hasNumbers = true;
      else if (this.charSets.symbols.chars.includes(char)) analysis.hasSymbols = true;
    }

    // Calcular tamaño del conjunto de caracteres usado
    if (analysis.hasLower) analysis.charSetSize += this.charSets.lower.chars.length;
    if (analysis.hasUpper) analysis.charSetSize += this.charSets.upper.chars.length;
    if (analysis.hasNumbers) analysis.charSetSize += this.charSets.numbers.chars.length;
    if (analysis.hasSymbols) analysis.charSetSize += this.charSets.symbols.chars.length;

    return analysis;
  }

  calculateEntropy(password) {
    if (!password) return 0;

    const analysis = this.analyzePassword(password);
    
    // Calcular bits por carácter basado en el conjunto de caracteres usado
    let bitsPerChar = 0;
    let charSetCount = 0;

    if (analysis.hasLower) {
      bitsPerChar += this.charSets.lower.bits;
      charSetCount++;
    }
    if (analysis.hasUpper) {
      bitsPerChar += this.charSets.upper.bits;
      charSetCount++;
    }
    if (analysis.hasNumbers) {
      bitsPerChar += this.charSets.numbers.bits;
      charSetCount++;
    }
    if (analysis.hasSymbols) {
      bitsPerChar += this.charSets.symbols.bits;
      charSetCount++;
    }

    // Promedio ponderado de bits por carácter
    const avgBitsPerChar = charSetCount > 0 ? bitsPerChar / charSetCount : 0;
    
    // Entropía total = longitud * bits por carácter
    let entropy = analysis.length * avgBitsPerChar;

    // Penalizaciones por patrones predecibles
    entropy -= analysis.sequentialChars * 2;     // Secuencias reducen entropía
    entropy -= analysis.repeatedChars * 1.5;     // Caracteres repetidos reducen entropía
    entropy -= (analysis.length - analysis.uniqueChars) * 0.5; // Caracteres duplicados

    // Penalización por patrones comunes
    if (analysis.commonPatterns.length > 0) {
      entropy -= analysis.commonPatterns.length * 3;
    }

    return Math.max(0, entropy);
  }

  calculateStrength(entropy) {
    let level, score;

    if (entropy >= 100) {
      level = "Muy Fuerte";
      score = 95 + Math.min(5, (entropy - 100) / 10);
    } else if (entropy >= 70) {
      level = "Fuerte";
      score = 70 + ((entropy - 70) / 30) * 25;
    } else if (entropy >= 50) {
      level = "Moderada";
      score = 40 + ((entropy - 50) / 20) * 30;
    } else if (entropy >= 30) {
      level = "Débil";
      score = 20 + ((entropy - 30) / 20) * 20;
    } else {
      level = "Muy Débil";
      score = Math.max(0, (entropy / 30) * 20);
    }

    return {
      level,
      score: Math.min(100, Math.round(score))
    };
  }

  estimateCrackTime(entropy) {
    // Suponiendo 10^12 guesses por segundo (ataque moderno)
    const guessesPerSecond = 1e12;
    const possibleCombinations = Math.pow(2, entropy);
    const seconds = possibleCombinations / guessesPerSecond;

    if (seconds < 1) return "Instantáneo";
    if (seconds < 60) return "Segundos";
    if (seconds < 3600) return "Minutos";
    if (seconds < 86400) return "Horas";
    if (seconds < 2592000) return "Días";
    if (seconds < 31536000) return "Meses";
    if (seconds < 315360000) return "Años";
    if (seconds < 3153600000) return "Décadas";
    return "Siglos";
  }

  countSequentialChars(password) {
    let sequentialCount = 0;
    const lowerPassword = password.toLowerCase();
    
    for (let i = 0; i < lowerPassword.length - 2; i++) {
      const triplet = lowerPassword.substr(i, 3);
      
      // Verificar secuencias numéricas
      if ('0123456789'.includes(triplet) && this.isSequential(triplet)) {
        sequentialCount++;
      }
      
      // Verificar secuencias de teclado (qwerty, etc.)
      const keyboardSequences = [
        'qwe', 'wer', 'ert', 'rty', 'tyu', 'yui', 'uio', 'iop',
        'asd', 'sdf', 'dfg', 'fgh', 'ghj', 'hjk', 'jkl',
        'zxc', 'xcv', 'cvb', 'vbn', 'bnm'
      ];
      
      if (keyboardSequences.includes(triplet)) {
        sequentialCount++;
      }
    }
    
    return sequentialCount;
  }

  countRepeatedChars(password) {
    let repeatedCount = 0;
    
    for (let i = 0; i < password.length - 2; i++) {
      if (password[i] === password[i + 1] && password[i] === password[i + 2]) {
        repeatedCount++;
      }
    }
    
    return repeatedCount;
  }

  checkCommonPatterns(password) {
    const patterns = [];
    const lowerPassword = password.toLowerCase();
    
    // Patrones comunes
    const commonPatterns = [
      { pattern: /^123/, description: 'Comienza con secuencia numérica' },
      { pattern: /123$/, description: 'Termina con secuencia numérica' },
      { pattern: /^abc/, description: 'Comienza con secuencia alfabética' },
      { pattern: /abc$/, description: 'Termina con secuencia alfabética' },
      { pattern: /^qwe/, description: 'Comienza con patrón de teclado' },
      { pattern: /qwe$/, description: 'Termina con patrón de teclado' },
      { pattern: /(.)\1{2,}/, description: 'Caracteres repetidos' },
      { pattern: /^(password|admin|root|test)/, description: 'Palabra común al inicio' },
      { pattern: /(password|admin|root|test)$/, description: 'Palabra común al final' }
    ];
    
    for (const { pattern, description } of commonPatterns) {
      if (pattern.test(lowerPassword)) {
        patterns.push(description);
      }
    }
    
    return patterns;
  }

  isSequential(str) {
    for (let i = 1; i < str.length; i++) {
      if (str.charCodeAt(i) !== str.charCodeAt(i - 1) + 1) {
        return false;
      }
    }
    return true;
  }

  getValidationErrors(password, analysis) {
    const errors = [];
    
    if (password.length < 8) {
      errors.push('La contraseña debe tener al menos 8 caracteres');
    }
    
    if (analysis.uniqueChars < 4) {
      errors.push('La contraseña debe contener al menos 4 caracteres únicos');
    }
    
    if (!analysis.hasLower) {
      errors.push('Debe contener letras minúsculas');
    }
    
    if (!analysis.hasUpper) {
      errors.push('Debe contener letras mayúsculas');
    }
    
    if (!analysis.hasNumbers) {
      errors.push('Debe contener números');
    }
    
    if (!analysis.hasSymbols) {
      errors.push('Debe contener símbolos especiales');
    }
    
    if (analysis.sequentialChars > 2) {
      errors.push('Demasiadas secuencias predecibles');
    }
    
    if (analysis.repeatedChars > 1) {
      errors.push('Demasiados caracteres repetidos');
    }
    
    return errors;
  }

  getSuggestions(analysis, entropy) {
    const suggestions = [];
    
    if (analysis.length < 12) {
      suggestions.push('Usa al menos 12 caracteres para mayor seguridad');
    }
    
    if (entropy < 60) {
      suggestions.push('Combina mayúsculas, minúsculas, números y símbolos');
    }
    
    if (analysis.uniqueChars < analysis.length * 0.7) {
      suggestions.push('Usa más caracteres únicos en lugar de repetir');
    }
    
    if (analysis.sequentialChars > 0) {
      suggestions.push('Evita secuencias como "123", "abc" o patrones de teclado');
    }
    
    if (!analysis.hasSymbols) {
      suggestions.push('Agrega símbolos como !, @, #, $ para aumentar la entropía');
    }
    
    if (entropy < 40) {
      suggestions.push('Considera usar una frase de contraseña con palabras aleatorias');
    }
    
    return suggestions.slice(0, 3);
  }

  generateStrongPassword(length = 16) {
    const allChars = 
      this.charSets.lower.chars + 
      this.charSets.upper.chars + 
      this.charSets.numbers.chars + 
      this.charSets.symbols.chars;
    
    let password = '';
    
    // Asegurar al menos un carácter de cada tipo
    password += this.getRandomChar(this.charSets.lower.chars);
    password += this.getRandomChar(this.charSets.upper.chars);
    password += this.getRandomChar(this.charSets.numbers.chars);
    password += this.getRandomChar(this.charSets.symbols.chars);
    
    // Completar con caracteres aleatorios
    for (let i = password.length; i < length; i++) {
      password += this.getRandomChar(allChars);
    }
    
    // Mezclar los caracteres
    return this.shuffleString(password);
  }

  generateMemorablePassword(wordCount = 4) {
    const words = [
      'cable', 'nube', 'salto', 'fruto', 'luz', 'vuelo', 'mar', 'sol', 
      'rio', 'monte', 'bosque', 'cielo', 'estrella', 'luna', 'fuego',
      'agua', 'tierra', 'aire', 'piedra', 'metal', 'hoja', 'flor',
      'animal', 'pajaro', 'pez', 'tigre', 'leon', 'aguila', 'delfin'
    ];
    
    const separators = ['-', '_', '.', '@', '#', '$', '!'];
    const numbers = '0123456789';
    
    let password = '';
    
    for (let i = 0; i < wordCount; i++) {
      if (i > 0) {
        password += this.getRandomChar(separators);
      }
      
      const word = words[Math.floor(Math.random() * words.length)];
      // Capitalizar aleatoriamente algunas palabras
      password += Math.random() > 0.5 ? word.charAt(0).toUpperCase() + word.slice(1) : word;
    }
    
    // Agregar un número al final
    password += this.getRandomChar(numbers);
    password += this.getRandomChar(numbers);
    
    return password;
  }

  getRandomChar(charSet) {
    return charSet[Math.floor(Math.random() * charSet.length)];
  }

  shuffleString(str) {
    const array = str.split('');
    for (let i = array.length - 1; i > 0; i--) {
      const j = Math.floor(Math.random() * (i + 1));
      [array[i], array[j]] = [array[j], array[i]];
    }
    return array.join('');
  }
}

module.exports = PasswordValidator;
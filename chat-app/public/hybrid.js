// ============================================
// HYBRID ENCRYPTION LIBRARY (public/hybrid.js)
// ============================================
// RSA + AES hybrid encryption for secure chat
// ============================================

// ===== RSA KEY GENERATION =====
async function generateRSAKey() {
  try {
    const keyPair = await window.crypto.subtle.generateKey(
      {
        name: 'RSA-OAEP',
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: 'SHA-256'
      },
      true,
      ['encrypt', 'decrypt']
    );
    console.log('✓ RSA-2048 key pair generated');
    return keyPair;
  } catch (error) {
    console.error('RSA key generation failed:', error);
    throw error;
  }
}

// ===== EXPORT/IMPORT PUBLIC KEY =====
async function exportPublicKey(key) {
  try {
    const exported = await window.crypto.subtle.exportKey('spki', key);
    const base64 = btoa(String.fromCharCode(...new Uint8Array(exported)));
    return base64;
  } catch (error) {
    console.error('Public key export failed:', error);
    throw error;
  }
}

async function importPublicKey(base64Key) {
  try {
    const binary = Uint8Array.from(atob(base64Key), c => c.charCodeAt(0));
    const key = await window.crypto.subtle.importKey(
      'spki',
      binary,
      { name: 'RSA-OAEP', hash: 'SHA-256' },
      true,
      ['encrypt']
    );
    return key;
  } catch (error) {
    console.error('Public key import failed:', error);
    throw error;
  }
}

// ===== AES KEY GENERATION =====
async function generateAESKey() {
  try {
    const key = await window.crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt']
    );
    console.log('✓ AES-256-GCM key generated');
    return key;
  } catch (error) {
    console.error('AES key generation failed:', error);
    throw error;
  }
}

// ===== ENCRYPT AES KEY WITH RSA =====
async function encryptAESKeyWithRSA(aesKey, recipientPublicKey) {
  try {
    // Export AES key as raw bytes
    const aesKeyRaw = await window.crypto.subtle.exportKey('raw', aesKey);
    
    // Encrypt with RSA public key
    const encrypted = await window.crypto.subtle.encrypt(
      { name: 'RSA-OAEP' },
      recipientPublicKey,
      aesKeyRaw
    );
    
    console.log('✓ AES key encrypted with RSA');
    return new Uint8Array(encrypted);
  } catch (error) {
    console.error('AES key encryption failed:', error);
    throw error;
  }
}

// ===== DECRYPT AES KEY WITH RSA =====
async function decryptAESKeyWithRSA(encryptedKey, privateKey) {
  try {
    // Decrypt with RSA private key
    const decrypted = await window.crypto.subtle.decrypt(
      { name: 'RSA-OAEP' },
      privateKey,
      encryptedKey
    );
    
    // Import as AES key
    const aesKey = await window.crypto.subtle.importKey(
      'raw',
      decrypted,
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt']
    );
    
    console.log('✓ AES key decrypted with RSA');
    return aesKey;
  } catch (error) {
    console.error('AES key decryption failed:', error);
    throw error;
  }
}

// ===== AES MESSAGE ENCRYPTION =====
async function aesEncrypt(key, plaintext) {
  try {
    // Generate random IV (12 bytes for GCM)
    const iv = window.crypto.getRandomValues(new Uint8Array(12));
    
    // Encrypt message
    const encrypted = await window.crypto.subtle.encrypt(
      { name: 'AES-GCM', iv },
      key,
      new TextEncoder().encode(plaintext)
    );
    
    console.log('✓ Message encrypted with AES-256-GCM');
    return {
      ciphertext: new Uint8Array(encrypted),
      iv: iv
    };
  } catch (error) {
    console.error('AES encryption failed:', error);
    throw error;
  }
}

// ===== AES MESSAGE DECRYPTION =====
async function aesDecrypt(key, ciphertext, iv) {
  try {
    const decrypted = await window.crypto.subtle.decrypt(
      { name: 'AES-GCM', iv },
      key,
      ciphertext
    );
    
    const plaintext = new TextDecoder().decode(decrypted);
    console.log('✓ Message decrypted with AES-256-GCM');
    return plaintext;
  } catch (error) {
    console.error('AES decryption failed:', error);
    throw error;
  }
}

// ===== RSA MESSAGE ENCRYPTION (DIRECT) =====
async function rsaEncrypt(publicKey, plaintext) {
  try {
    const encoded = new TextEncoder().encode(plaintext);
    const encrypted = await window.crypto.subtle.encrypt(
      { name: 'RSA-OAEP' },
      publicKey,
      encoded
    );
    console.log('✓ Message encrypted with RSA-OAEP');
    return new Uint8Array(encrypted);
  } catch (error) {
    console.error('RSA encryption failed:', error);
    throw error;
  }
}

// ===== RSA MESSAGE DECRYPTION (DIRECT) =====
async function rsaDecrypt(privateKey, ciphertext) {
  try {
    const decrypted = await window.crypto.subtle.decrypt(
      { name: 'RSA-OAEP' },
      privateKey,
      ciphertext
    );
    const plaintext = new TextDecoder().decode(decrypted);
    console.log('✓ Message decrypted with RSA-OAEP');
    return plaintext;
  } catch (error) {
    console.error('RSA decryption failed:', error);
    throw error;
  }
}

// ===== UTILITY: BYTES TO HEX =====
function bytesToHex(bytes) {
  return Array.from(bytes)
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

// ===== UTILITY: HEX TO BYTES =====
function hexToBytes(hex) {
  const bytes = [];
  for (let i = 0; i < hex.length; i += 2) {
    bytes.push(parseInt(hex.substr(i, 2), 16));
  }
  return new Uint8Array(bytes);
}

// ===== EXPORT FUNCTIONS =====
window.HybridCrypto = {
  generateRSAKey,
  exportPublicKey,
  importPublicKey,
  generateAESKey,
  encryptAESKeyWithRSA,
  decryptAESKeyWithRSA,
  aesEncrypt,
  aesDecrypt,
  rsaEncrypt,
  rsaDecrypt,
  bytesToHex,
  hexToBytes
};

console.log('✓ Hybrid Crypto Library loaded');

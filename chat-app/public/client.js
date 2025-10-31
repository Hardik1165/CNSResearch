
// ===== UNIFIED CLIENT FOR HYBRID CHAT BRIDGE =====
const socket = io('http://localhost:3000');
let currentUser = null;
let onlineUsers = [];
let sessionKeys = {};
let rsaKeyPair = null;
let myPublicKeyBase64 = null;
let publicKeyCache = {}; // Cache for RSA public keys of other chat-app users

console.log('🔒 Chat App Client Initialized');

// ===== LOGIN HANDLER =====
async function handleLogin(e) {
  e.preventDefault();
  const username = document.getElementById('usernameInput').value.trim();
  if (!username || username.length < 2) {
    showNotification('Username must be at least 2 characters', 'error');
    return;
  }
  try {
    console.log('🔑 Generating RSA-2048 key pair...');
    rsaKeyPair = await HybridCrypto.generateRSAKey();
    myPublicKeyBase64 = await HybridCrypto.exportPublicKey(rsaKeyPair.publicKey);
    console.log('✓ RSA-2048 key pair generated successfully');
    console.log('📤 Preparing to share public key with server...');
  } catch (error) {
    console.error('❌ RSA key generation failed:', error);
    showNotification('Failed to generate encryption keys', 'error');
    return;
  }
  currentUser = { username };
  socket.emit('register', {
    userId: socket.id,
    username: username,
    publicKey: myPublicKeyBase64,
    appType: 'chat-app' // Identify as chat-app
  });
  setTimeout(() => {
    document.getElementById('loginScreen').style.display = 'none';
    document.getElementById('chatScreen').style.display = 'flex';
    document.getElementById('messageInput').focus();
  }, 500);
}

// ===== SOCKET EVENTS =====
socket.on('users', (users) => {
  // Filter users based on app type
  onlineUsers = users.map(user => ({
    ...user,
    isChatAppUser: user.appType === 'chat-app'
  }));
  updateUsersList();
});
socket.on('user_joined', (data) => {
  showNotification(`${data.username} joined the chat`, 'info');
  updateUsersList();
});
socket.on('user_left', (data) => {
  showNotification(`${data.username} left the chat`, 'info');
  updateUsersList();
});
socket.on('receiveSessionKey', async ({ from, encryptedAESKeyHex }) => {
  try {
    const encryptedBytes = HybridCrypto.hexToBytes(encryptedAESKeyHex);
    const aesKey = await HybridCrypto.decryptAESKeyWithRSA(
      encryptedBytes,
      rsaKeyPair.privateKey
    );
    sessionKeys[from] = aesKey;
    showNotification('Session established!', 'success');
  } catch (error) {
    showNotification('Failed to establish session', 'error');
  }
});
socket.on('chatMsg', async (msg) => {
  const { from, ciphertextHex, ivHex, timestamp, type } = msg;
  try {
    let plaintext;
    const ciphertext = HybridCrypto.hexToBytes(ciphertextHex);
    
    if (type === 'rsa-internal') {
      // RSA decryption for internal Chat App messages
      console.log('📨 Received internal Chat App message - using RSA decryption');
      plaintext = await HybridCrypto.rsaDecrypt(rsaKeyPair.privateKey, ciphertext);
      console.log('✓ Message decrypted successfully using RSA private key');
    } else {
      // Hybrid decryption for cross-app messages
      const sessionKey = sessionKeys[from];
      if (!sessionKey) {
        displayMessage('System', '[No session key - Exchange keys first]', timestamp, 'received');
        return;
      }
      const iv = HybridCrypto.hexToBytes(ivHex);
      plaintext = await HybridCrypto.aesDecrypt(sessionKey, ciphertext, iv);
    }
    
    displayMessage(from, plaintext, timestamp, 'received');
  } catch (error) {
    displayMessage(from, '[Decryption failed]', timestamp, 'received');
    console.error(error);
  }
});

// ===== KEY EXCHANGE =====
async function handleExchangeKey() {
  const recipientId = document.getElementById('recipientSelect').value;
  if (!recipientId) {
    showNotification('Please select a recipient', 'warning');
    return;
  }
  try {
    socket.emit('getPublicKey', { recipientId }, async (response) => {
      if (!response || !response.success) {
        showNotification('Failed to get recipient public key', 'error');
        return;
      }
      const recipientPublicKey = await HybridCrypto.importPublicKey(response.publicKey);
      const aesKey = await HybridCrypto.generateAESKey();
      sessionKeys[recipientId] = aesKey;
      const encryptedAESKey = await HybridCrypto.encryptAESKeyWithRSA(aesKey, recipientPublicKey);
      socket.emit('exchangeSessionKey', {
        to: recipientId,
        from: socket.id,
        encryptedAESKeyHex: HybridCrypto.bytesToHex(encryptedAESKey)
      });
      showNotification('Session key sent!', 'success');
    });
  } catch (error) {
    showNotification('Failed to exchange session key', 'error');
  }
}

// ===== SEND MESSAGE =====
async function sendMessage() {
  const messageInput = document.getElementById('messageInput');
  const message = messageInput.value.trim();
  const recipientSelect = document.getElementById('recipientSelect');
  const recipientId = recipientSelect.value;
  if (!message) {
    showNotification('Please enter a message', 'warning');
    return;
  }
  if (!recipientId) {
    showNotification('Please select a recipient', 'warning');
    return;
  }
  
  try {
    // Check if recipient is from the same app (chat-app)
    const recipient = onlineUsers.find(u => u.id === recipientId);
    const isInternalMessage = !!(recipient && recipient.isChatAppUser);
    
    if (isInternalMessage) {
      // Use RSA-only for internal messages
      console.log('💬 Sending internal Chat App message using RSA');
      
      const sendWithPublicKey = async (publicKey) => {
        try {
          const recipientPublicKey = await HybridCrypto.importPublicKey(publicKey);
          console.log('🔒 Encrypting message with recipient\'s RSA public key');
          const ciphertext = await HybridCrypto.rsaEncrypt(recipientPublicKey, message);
          
          socket.emit('chatMsg', {
            from: socket.id,
            to: recipientId,
            ciphertextHex: HybridCrypto.bytesToHex(ciphertext),
            timestamp: new Date().toISOString(),
            type: 'rsa-internal'
          });
          console.log('✉️ RSA encrypted message sent successfully');
        } catch (error) {
          console.error('❌ Failed to encrypt or send message:', error);
          showNotification('Failed to send encrypted message', 'error');
        }
      };

      // Use cached public key if available
      if (publicKeyCache[recipientId]) {
        console.log('📝 Using cached RSA public key');
        await sendWithPublicKey(publicKeyCache[recipientId]);
      } else {
        console.log('🔑 Requesting recipient\'s RSA public key');
        socket.emit('getPublicKey', { recipientId }, async (response) => {
          if (!response || !response.success) {
            console.error('❌ Failed to get recipient public key');
            showNotification('Failed to get recipient public key', 'error');
            return;
          }
          // Cache the public key for future use
          publicKeyCache[recipientId] = response.publicKey;
          await sendWithPublicKey(response.publicKey);
        });
      }
    } else {
      // Use hybrid encryption for cross-app messages
      const sessionKey = sessionKeys[recipientId];
      if (!sessionKey) {
        showNotification('No session key. Please exchange keys first.', 'warning');
        return;
      }
      const { ciphertext, iv } = await HybridCrypto.aesEncrypt(sessionKey, message);
      socket.emit('chatMsg', {
        from: socket.id,
        to: recipientId,
        ciphertextHex: HybridCrypto.bytesToHex(ciphertext),
        ivHex: HybridCrypto.bytesToHex(iv),
        timestamp: new Date().toISOString(),
        type: 'hybrid'
      });
    }
    
    displayMessage('You', message, new Date().toISOString(), 'sent');
    messageInput.value = '';
    messageInput.focus();
  } catch (error) {
    showNotification('Failed to send message', 'error');
    console.error(error);
  }
}

// ===== DISPLAY MESSAGE =====
function displayMessage(username, text, timestamp, type) {
  const container = document.getElementById('messages');
  const time = new Date(timestamp).toLocaleTimeString();
  const messageDiv = document.createElement('div');
  messageDiv.className = `message ${type}`;
  messageDiv.innerHTML = `
    <div class="message-header">
      <span>${username}</span>
      <span>${time}</span>
    </div>
    <div class="message-text">${escapeHtml(text)}</div>
  `;
  container.appendChild(messageDiv);
  container.scrollTop = container.scrollHeight;
}

// ===== UPDATE USERS LIST =====
function updateUsersList() {
  const recipientSelect = document.getElementById('recipientSelect');
  const currentValue = recipientSelect.value;
  recipientSelect.innerHTML = '<option value="">Select recipient</option>';
  
  // First add Chat App users
  const chatAppUsers = onlineUsers.filter(user => user.isChatAppUser && user.id !== socket.id);
  if (chatAppUsers.length > 0) {
    const chatAppGroup = document.createElement('optgroup');
    chatAppGroup.label = '💬 Chat App Users (RSA)';
    chatAppUsers.forEach(user => {
      const option = document.createElement('option');
      option.value = user.id;
      option.textContent = user.username + ' 🔒';
      chatAppGroup.appendChild(option);
    });
    recipientSelect.appendChild(chatAppGroup);
  }

  // Then add other app users
  const otherUsers = onlineUsers.filter(user => !user.isChatAppUser && user.id !== socket.id);
  if (otherUsers.length > 0) {
    const whatsappUsers = otherUsers.filter(user => user.appType === 'whatsapp-clone');
    if (whatsappUsers.length > 0) {
      const whatsappGroup = document.createElement('optgroup');
      whatsappGroup.label = '📱 Chat App (Hybrid)';
      whatsappUsers.forEach(user => {
        const option = document.createElement('option');
        option.value = user.id;
        option.textContent = user.username + (sessionKeys[user.id] ? ' 🔒' : ' 🔑');
        whatsappGroup.appendChild(option);
      });
      recipientSelect.appendChild(whatsappGroup);
    }

    const unknownAppUsers = otherUsers.filter(user => user.appType !== 'whatsapp-clone');
    if (unknownAppUsers.length > 0) {
      const otherGroup = document.createElement('optgroup');
      otherGroup.label = '🔐 Other Apps (Hybrid)';
      unknownAppUsers.forEach(user => {
        const option = document.createElement('option');
        option.value = user.id;
        option.textContent = user.username + (sessionKeys[user.id] ? ' 🔒' : ' 🔑');
        otherGroup.appendChild(option);
      });
      recipientSelect.appendChild(otherGroup);
    }
  }

  recipientSelect.value = currentValue;
  document.getElementById('userCount').textContent = 
    `${onlineUsers.length} users online (${chatAppUsers.length} Chat App, ${otherUsers.length} Other)`;
}

// ===== UTILITY FUNCTIONS =====
function escapeHtml(text) {
  const div = document.createElement('div');
  div.textContent = text;
  return div.innerHTML;
}
function showNotification(message, type) {
  const notification = document.createElement('div');
  notification.className = `notification ${type}`;
  notification.textContent = message;
  document.body.appendChild(notification);
  setTimeout(() => {
    notification.remove();
  }, 4000);
}

// Show/hide exchange key button based on recipient type
document.getElementById('recipientSelect').onchange = function() {
  const recipientId = this.value;
  const recipient = onlineUsers.find(u => u.id === recipientId);
  const exchangeKeyBtn = document.getElementById('exchangeKeyBtn');
  
  if (recipient && !recipient.isChatAppUser) {
    exchangeKeyBtn.style.display = 'block';
  } else {
    exchangeKeyBtn.style.display = 'none';
  }
};

// ===== EVENT BINDINGS =====
document.getElementById('joinButton').onclick = handleLogin;
document.getElementById('usernameInput').onkeyup = e => { if (e.key === 'Enter') handleLogin(e); };
document.getElementById('sendButton').onclick = sendMessage;
document.getElementById('messageInput').onkeyup = e => { if (e.key === 'Enter') sendMessage(); };
document.getElementById('exchangeKeyBtn').onclick = handleExchangeKey;
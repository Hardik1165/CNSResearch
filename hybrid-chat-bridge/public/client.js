// Initialize socket connection
const socket = io();

// Initialize global variables
let myUserId = null;
let myUsername = null;
let onlineUsers = [];
let sessionKeys = {};
let myPublicKeyBase64 = null;
let rsaKeyPair = null;

// Initialize encryption and socket connection
async function initializeApp() {
  try {
    // Generate RSA key pair
    rsaKeyPair = await HybridCrypto.generateRSAKey();
    myPublicKeyBase64 = await HybridCrypto.exportPublicKey(rsaKeyPair.publicKey);
    
    // Set up UI event listeners
    setupUIListeners();
    
    // Update connection status
    updateStatus('Connected', 'success');
  } catch (error) {
    console.error('Initialization failed:', error);
    updateStatus('Initialization Failed', 'error');
  }
}

// Receive online users list
socket.on('users', (users) => {
  onlineUsers = users.filter(u => u.id !== myUserId);
  updateUsersList();
});

  // User joined notification
  socket.on('user_joined', ({ userId, username }) => {
    if (userId !== myUserId) {
      showNotification(`${username} joined the chat`, 'info');
    }
  });

  // User left notification
  socket.on('user_left', ({ username }) => {
    showNotification(`${username} left the chat`, 'info');
  });

  // Receive session key from another user
  socket.on('receiveSessionKey', async ({ from, encryptedAESKeyHex }) => {
    try {
      const encryptedBytes = HybridCrypto.hexToBytes(encryptedAESKeyHex);
      const aesKey = await HybridCrypto.decryptAESKeyWithRSA(
        encryptedBytes,
        rsaKeyPair.privateKey
      );
      
      sessionKeys[from] = aesKey;
      console.log(`✓ Session key received from ${from}`);
      showNotification(`Secure session established with ${getUsernameById(from)}`, 'success');
    } catch (error) {
      console.error('Failed to decrypt session key:', error);
      showNotification('Failed to establish secure session', 'error');
    }
  });

  // Receive encrypted chat message
  socket.on('chatMsg', async ({ from, ciphertextHex, ivHex, timestamp }) => {
    try {
      const sessionKey = sessionKeys[from];
      
      if (!sessionKey) {
        showNotification(`No session key for ${getUsernameById(from)}. Please exchange keys first.`, 'warning');
        return;
      }

      const ciphertext = HybridCrypto.hexToBytes(ciphertextHex);
      const iv = HybridCrypto.hexToBytes(ivHex);
      
      const plaintext = await HybridCrypto.aesDecrypt(sessionKey, ciphertext, iv);
      
      displayMessage(from, plaintext, timestamp, 'received');
    } catch (error) {
      console.error('Failed to decrypt message:', error);
      displayMessage(from, '[Decryption failed]', timestamp, 'received');
    }
  });

  // Message sent confirmation
  socket.on('msgSent', ({ success, timestamp }) => {
    if (success) {
      console.log('✓ Message delivered');
    }
  });

  // Typing indicator
  socket.on('userTyping', ({ from }) => {
    showTypingIndicator(from);
  });

  socket.on('userStoppedTyping', ({ from }) => {
    hideTypingIndicator(from);
  });

  // Error handling
  socket.on('error', ({ message }) => {
    console.error('Server error:', message);
    showNotification(message, 'error');
  });

  socket.on('disconnect', () => {
    console.log('Disconnected from server');
    updateStatus('Disconnected', 'error');
  });


// ===== UI EVENT LISTENERS =====
function setupUIListeners() {
  // Login button
  document.getElementById('loginBtn').addEventListener('click', handleLogin);

  // Send session key button
  document.getElementById('exchangeKeyBtn').addEventListener('click', handleExchangeKey);

  // Send message button
  document.getElementById('sendBtn').addEventListener('click', handleSendMessage);

  // Enter key to send message
  document.getElementById('messageInput').addEventListener('keypress', (e) => {
    if (e.key === 'Enter') {
      handleSendMessage();
    }
  });

  // Typing indicator
  document.getElementById('messageInput').addEventListener('input', () => {
    const recipient = document.getElementById('recipientSelect').value;
    if (recipient) {
      socket.emit('typing', { to: recipient });
    }
  });

  document.getElementById('messageInput').addEventListener('blur', () => {
    const recipient = document.getElementById('recipientSelect').value;
    if (recipient) {
      socket.emit('stopTyping', { to: recipient });
    }
  });
}

// ===== LOGIN HANDLER =====
function handleLogin() {
  const username = document.getElementById('usernameInput').value.trim();
  
  if (!username || username.length < 2) {
    showNotification('Username must be at least 2 characters', 'error');
    return;
  }

  myUserId = `user_${Date.now()}_${Math.random().toString(36).substr(2, 9)}`;
  myUsername = username;

  // Register with server
  socket.emit('register', {
    userId: myUserId,
    username: myUsername,
    publicKey: myPublicKeyBase64
  });

  // Show chat interface
  document.getElementById('loginSection').style.display = 'none';
  document.getElementById('chatSection').style.display = 'flex';
  document.getElementById('currentUser').textContent = myUsername;
  
  showNotification(`Welcome, ${myUsername}!`, 'success');
}

// ===== KEY EXCHANGE HANDLER =====
async function handleExchangeKey() {
  const recipientId = document.getElementById('recipientSelect').value;
  
  if (!recipientId) {
    showNotification('Please select a recipient', 'warning');
    return;
  }

  try {
    // Get recipient's public key from server
    socket.emit('getPublicKey', { recipientId }, async (response) => {
      if (!response.success) {
        showNotification(response.error, 'error');
        return;
      }

      const recipientPublicKey = await HybridCrypto.importPublicKey(response.publicKey);
      
      // Generate new AES session key
      const aesKey = await HybridCrypto.generateAESKey();
      sessionKeys[recipientId] = aesKey;

      // Encrypt AES key with recipient's RSA public key
      const encryptedAESKey = await HybridCrypto.encryptAESKeyWithRSA(
        aesKey,
        recipientPublicKey
      );

      // Send encrypted AES key to recipient
      socket.emit('exchangeSessionKey', {
        to: recipientId,
        from: myUserId,
        encryptedAESKeyHex: HybridCrypto.bytesToHex(encryptedAESKey)
      });

      showNotification(`Session key sent to ${getUsernameById(recipientId)}`, 'success');
    });
  } catch (error) {
    console.error('Key exchange failed:', error);
    showNotification('Failed to exchange session key', 'error');
  }
}

// ===== SEND MESSAGE HANDLER =====
async function handleSendMessage() {
  const recipientId = document.getElementById('recipientSelect').value;
  const messageText = document.getElementById('messageInput').value.trim();

  if (!recipientId) {
    showNotification('Please select a recipient', 'warning');
    return;
  }

  if (!messageText) {
    showNotification('Please enter a message', 'warning');
    return;
  }

  const sessionKey = sessionKeys[recipientId];
  if (!sessionKey) {
    showNotification('No session key. Please exchange keys first.', 'warning');
    return;
  }

  try {
    // Encrypt message with AES
    const { ciphertext, iv } = await HybridCrypto.aesEncrypt(sessionKey, messageText);

    // Send encrypted message
    socket.emit('chatMsg', {
      from: myUserId,
      to: recipientId,
      ciphertextHex: HybridCrypto.bytesToHex(ciphertext),
      ivHex: HybridCrypto.bytesToHex(iv),
      timestamp: new Date().toISOString()
    });

    // Display sent message
    displayMessage(myUserId, messageText, new Date().toISOString(), 'sent');

    // Clear input
    document.getElementById('messageInput').value = '';
  } catch (error) {
    console.error('Failed to send message:', error);
    showNotification('Failed to send message', 'error');
  }
}

// ===== DISPLAY MESSAGE =====
function displayMessage(userId, text, timestamp, type) {
  const container = document.getElementById('messagesContainer');
  const username = userId === myUserId ? 'You' : getUsernameById(userId);
  const time = new Date(timestamp).toLocaleTimeString();

  const messageDiv = document.createElement('div');
  messageDiv.className = `message ${type}`;
  messageDiv.innerHTML = `
    <div class="message-header">
      <span class="username">${username}</span>
      <span class="timestamp">${time}</span>
    </div>
    <div class="message-text">${escapeHtml(text)}</div>
  `;

  container.appendChild(messageDiv);
  container.scrollTop = container.scrollHeight;
}

// ===== UPDATE USERS LIST =====
function updateUsersList() {
  const usersList = document.getElementById('usersList');
  const recipientSelect = document.getElementById('recipientSelect');

  usersList.innerHTML = '';
  recipientSelect.innerHTML = '<option value="">Select recipient</option>';

  if (onlineUsers.length === 0) {
    usersList.innerHTML = '<p class="no-users">No other users online</p>';
    return;
  }

  onlineUsers.forEach(user => {
    // Add to users list
    const userDiv = document.createElement('div');
    userDiv.className = 'user-item';
    userDiv.innerHTML = `
      <span class="status-dot"></span>
      <span class="username">${escapeHtml(user.username)}</span>
      ${sessionKeys[user.id] ? '<span class="key-indicator">🔒</span>' : ''}
    `;
    usersList.appendChild(userDiv);

    // Add to recipient dropdown
    const option = document.createElement('option');
    option.value = user.id;
    option.textContent = user.username;
    recipientSelect.appendChild(option);
  });
}

// ===== UTILITY FUNCTIONS =====
function getUsernameById(userId) {
  const user = onlineUsers.find(u => u.id === userId);
  return user ? user.username : userId;
}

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

function updateStatus(status, type) {
  const statusEl = document.getElementById('connectionStatus');
  statusEl.textContent = status;
  statusEl.className = `status ${type}`;
}

function showTypingIndicator(userId) {
  const indicator = document.getElementById('typingIndicator');
  indicator.textContent = `${getUsernameById(userId)} is typing...`;
  indicator.classList.remove('hidden');
}

function hideTypingIndicator(userId) {
  const indicator = document.getElementById('typingIndicator');
  indicator.classList.add('hidden');
}

// ===== START APPLICATION =====
window.addEventListener('DOMContentLoaded', initializeApp);
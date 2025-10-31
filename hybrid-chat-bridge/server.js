// ============================================
// HYBRID CHAT BRIDGE SERVER (server.js)
// ============================================
// Bridges RSA and AES chat apps with hybrid encryption
// ============================================

const express = require('express');
const http = require('http');
const socketio = require('socket.io');
const cors = require('cors');
const path = require('path');

const app = express();
const server = http.createServer(app);
const io = socketio(server, {
  cors: {
    origin: "*",
    methods: ["GET", "POST"]
  }
});

const PORT = process.env.PORT || 3000;

// ===== MIDDLEWARE =====
app.use(express.static('public'));
app.use(express.json());
app.use(cors());

// ===== DATA STORAGE =====
const users = {};           // userId -> { publicKey, socketId, username }
const sessionKeys = {};     // 'userA-userB' -> encrypted session info
const messageHistory = [];  // Store last 50 messages

// Helper: Create consistent session key for two users
function getSessionId(userA, userB) {
  return [userA, userB].sort().join('-');
}

// ===== ROUTES =====
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.get('/api/users', (req, res) => {
  const userList = Object.keys(users).map(id => ({
    id,
    username: users[id].username,
    appType: users[id].appType
  }));
  res.json(userList);
});

// ===== SOCKET.IO EVENTS =====
io.on('connection', (socket) => {
  console.log(`[${new Date().toLocaleTimeString()}] Client connected: ${socket.id}`);

  // ===== USER REGISTRATION =====
  socket.on('register', ({ userId, username, publicKey, appType }) => {
    users[userId] = {
      publicKey,
      socketId: socket.id,
      username: username || userId,
      appType: appType,
      connectedAt: new Date()
    };
    socket.userId = userId;
    
    console.log(`[${new Date().toLocaleTimeString()}] User registered: ${username} (${userId})`);
    
    // Broadcast updated user list to all clients
    io.emit('users', Object.keys(users).map(id => ({
      id,
      username: users[id].username,
      appType: users[id].appType
    })));
    
    // Notify others
    socket.broadcast.emit('user_joined', {
      userId,
      username: users[userId].username
    });
  });

  // ===== GET PUBLIC KEY =====
  socket.on('getPublicKey', ({ recipientId }, callback) => {
    const recipientPublicKey = users[recipientId]?.publicKey;
    
    if (recipientPublicKey) {
      callback({ success: true, publicKey: recipientPublicKey });
      console.log(`[${new Date().toLocaleTimeString()}] Public key sent for ${recipientId}`);
    } else {
      callback({ success: false, error: 'User not found' });
      console.log(`[${new Date().toLocaleTimeString()}] Public key request failed - User ${recipientId} not found`);
    }
  });

  // ===== SESSION KEY EXCHANGE =====
  socket.on('exchangeSessionKey', ({ to, from, encryptedAESKeyHex }) => {
    const recipientSocket = users[to]?.socketId;
    
    if (recipientSocket) {
      // Store session info
      const sessionId = getSessionId(from, to);
      sessionKeys[sessionId] = {
        initiator: from,
        recipient: to,
        established: new Date()
      };
      
      // Forward encrypted AES key to recipient
      io.to(recipientSocket).emit('receiveSessionKey', {
        from,
        encryptedAESKeyHex
      });
      
      console.log(`[${new Date().toLocaleTimeString()}] Session key exchanged: ${from} -> ${to}`);
    } else {
      socket.emit('error', { message: `User ${to} not found or offline` });
    }
  });

  // ===== CHAT MESSAGE =====
  socket.on('chatMsg', (msg) => {
    const { from, to, ciphertextHex, ivHex, timestamp, type } = msg;
    const recipientSocket = users[to]?.socketId;
    
    if (recipientSocket) {
      // Store in history
      messageHistory.push({
        from,
        to,
        timestamp: timestamp || new Date().toISOString(),
        encrypted: true,
        type
      });
      
      // Keep only last 50 messages
      if (messageHistory.length > 50) {
        messageHistory.shift();
      }
      
      // Forward message to recipient with encryption type
      io.to(recipientSocket).emit('chatMsg', {
        from,
        to,
        ciphertextHex,
        ivHex,
        timestamp: timestamp || new Date().toISOString(),
        type
      });
      
      // Confirm to sender
      socket.emit('msgSent', { success: true, timestamp: new Date().toISOString() });
      
      console.log(`[${new Date().toLocaleTimeString()}] Message (${type}): ${from} -> ${to}`);
    } else {
      socket.emit('error', { message: `User ${to} not found or offline` });
    }
  });

  // ===== TYPING INDICATOR =====
  socket.on('typing', ({ to }) => {
    const recipientSocket = users[to]?.socketId;
    if (recipientSocket) {
      io.to(recipientSocket).emit('userTyping', {
        from: socket.userId
      });
    }
  });

  socket.on('stopTyping', ({ to }) => {
    const recipientSocket = users[to]?.socketId;
    if (recipientSocket) {
      io.to(recipientSocket).emit('userStoppedTyping', {
        from: socket.userId
      });
    }
  });

  // ===== DISCONNECT =====
  socket.on('disconnect', () => {
    const userId = socket.userId;
    if (userId && users[userId]) {
      const username = users[userId].username;
      delete users[userId];
      
      // Notify all users
      io.emit('user_left', { userId, username });
      io.emit('users', Object.keys(users).map(id => ({
        id,
        username: users[id].username,
        appType: users[id].appType
      })));
      
      console.log(`[${new Date().toLocaleTimeString()}] User disconnected: ${username} (${userId})`);
    }
  });

  // ===== ERROR HANDLING =====
  socket.on('error', (error) => {
    console.error(`[${new Date().toLocaleTimeString()}] Socket error: ${error}`);
  });
});

// ===== START SERVER =====
server.listen(PORT, () => {
  console.log(`\n╔══════════════════════════════════════════════╗`);
  console.log(`║  HYBRID CHAT BRIDGE SERVER STARTED          ║`);
  console.log(`║  Port: ${PORT}${' '.repeat(36 - PORT.toString().length)}║`);
  console.log(`║  URL: http://localhost:${PORT}${' '.repeat(32 - PORT.toString().length)}║`);
  console.log(`║  Encryption: Hybrid RSA + AES-256-GCM       ║`);
  console.log(`╚══════════════════════════════════════════════╝\n`);
  console.log(`Server ready for connections...`);
  console.log(`Press Ctrl+C to stop\n`);
});

// ===== GRACEFUL SHUTDOWN =====
process.on('SIGTERM', () => {
  console.log('SIGTERM received: closing server');
  server.close(() => console.log('Server closed'));
});

process.on('uncaughtException', (error) => {
  console.error('Uncaught Exception:', error);
});

process.on('unhandledRejection', (reason) => {
  console.error('Unhandled Rejection:', reason);
});
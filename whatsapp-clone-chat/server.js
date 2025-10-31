
const express = require("express");
const http = require("http");
const { Server } = require("socket.io");
const path = require("path");

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
    cors: {
        origin: "*",
        methods: ["GET", "POST"]
    }
});

app.use(express.static(path.join(__dirname, "public")));

// ===== USER DATA STRUCTURE =====
// users: Map<socketId, { id, username, publicKey, socketId }>
const users = new Map();

function getUserList() {
    return Array.from(users.values()).map(u => ({
        id: u.id,
        username: u.username,
        publicKey: u.publicKey
    }));
}

io.on("connection", (socket) => {
    // ===== USER REGISTRATION =====
    socket.on("user_login", (data) => {
        const { username, publicKey } = data;
        if (!username || !publicKey) {
            socket.emit("error", { message: "Username and public key required" });
            return;
        }
        const userId = socket.id;
        const user = {
            id: userId,
            username: username.trim(),
            publicKey: publicKey,
            socketId: socket.id
        };
        users.set(userId, user);
        // Notify all clients about new user
        io.emit("user_joined", {
            userId: userId,
            username: username,
            message: `${username} has joined the chat`
        });
        // Send current online users to the new user
        socket.emit("users", getUserList());
        // Update user count for all
        io.emit("user_count", users.size);
    });

    // ===== GET PUBLIC KEY FOR KEY EXCHANGE =====
    socket.on("getPublicKey", ({ recipientId }, cb) => {
        const user = users.get(recipientId);
        if (user) {
            cb && cb({ success: true, publicKey: user.publicKey });
        } else {
            cb && cb({ success: false });
        }
    });

    // ===== EXCHANGE SESSION KEY =====
    socket.on("exchangeSessionKey", ({ to, from, encryptedAESKeyHex }) => {
        // Forward the encrypted AES key to the recipient
        if (users.has(to)) {
            io.to(to).emit("receiveSessionKey", { from, encryptedAESKeyHex });
        }
    });

    // ===== ENCRYPTED MESSAGE SENDING =====
    socket.on("send_encrypted_message", (data) => {
        // Broadcast to all for now (can be changed to direct message)
        io.emit("receive_encrypted_message", {
            username: users.get(socket.id)?.username || "Unknown",
            encryptedMessage: data.encryptedMessage,
            timestamp: new Date().toLocaleTimeString()
        });
    });

    // ===== TYPING INDICATOR =====
    socket.on("typing", () => {
        const username = users.get(socket.id)?.username;
        if (username) socket.broadcast.emit("user_typing", username);
    });
    socket.on("stop_typing", () => {
        socket.broadcast.emit("user_stop_typing");
    });

    // ===== DISCONNECT HANDLER =====
    socket.on("disconnect", () => {
        const user = users.get(socket.id);
        if (user) {
            users.delete(socket.id);
            io.emit("user_left", {
                username: user.username,
                message: `${user.username} has left the chat`
            });
            io.emit("user_count", users.size);
        }
    });
});

const PORT = 4000;
server.listen(PORT, () => console.log("http://localhost:" + PORT));

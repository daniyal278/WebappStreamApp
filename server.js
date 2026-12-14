const express = require("express");
const multer = require("multer");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const app = express();
const PORT = 3000;
const DOMAIN_SUFFIX = "@streamapp2026.com";

const uploadDir = path.join(__dirname, "uploads");
const dbPath = path.join(__dirname, "posts.json");
const usersPath = path.join(__dirname, "users.json");

if (!fs.existsSync(uploadDir)) fs.mkdirSync(uploadDir, { recursive: true });
if (!fs.existsSync(dbPath)) fs.writeFileSync(dbPath, "[]", "utf8");
if (!fs.existsSync(usersPath)) fs.writeFileSync(usersPath, "[]", "utf8");

const storage = multer.diskStorage({
    destination: (_, __, cb) => cb(null, uploadDir),
    filename: (_, file, cb) => {
        const safeName = Date.now() + "-" + path.basename(file.originalname).replace(/[^a-zA-Z0-9._-]/g, "-");
        cb(null, safeName);
    }
});

const upload = multer({
    storage,
    limits: { fileSize: 100 * 1024 * 1024 }
});

const mimeTypes = {
    ".mp4": "video/mp4",
    ".webm": "video/webm",
    ".ogg": "video/ogg",
    ".mov": "video/quicktime",
    ".m4v": "video/mp4"
};

app.use(express.static(path.join(__dirname, "public")));
app.use("/uploads", express.static(uploadDir));
app.use(express.json());

function readJson(filePath, fallback) {
    try {
        return JSON.parse(fs.readFileSync(filePath, "utf8"));
    } catch {
        return fallback;
    }
}

function writeJson(filePath, data) {
    fs.writeFileSync(filePath, JSON.stringify(data, null, 2), "utf8");
}

function readPosts() {
    const raw = readJson(dbPath, []);
    if (!Array.isArray(raw)) return [];
    return raw.map((p) => ({
        ...p,
        likes: Array.isArray(p.likes) ? p.likes : [],
        comments: Array.isArray(p.comments) ? p.comments : []
    }));
}

function writePosts(posts) {
    writeJson(dbPath, posts);
}

function readUsers() {
    const raw = readJson(usersPath, []);
    return Array.isArray(raw) ? raw : [];
}

function writeUsers(users) {
    writeJson(usersPath, users);
}

function normalizeHandle(raw) {
    let clean = String(raw || "").trim().toLowerCase();
    if (!clean) return "";
    if (!clean.includes("@")) {
        clean = `${clean}${DOMAIN_SUFFIX}`;
    }
    return clean;
}

function hashPassword(password, salt = crypto.randomBytes(16).toString("hex")) {
    const derived = crypto.scryptSync(password, salt, 64).toString("hex");
    return `${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
    const [salt, key] = String(storedHash || "").split(":");
    if (!salt || !key) return false;
    const derived = crypto.scryptSync(password, salt, 64);
    const keyBuf = Buffer.from(key, "hex");
    if (derived.length !== keyBuf.length) return false;
    return crypto.timingSafeEqual(derived, keyBuf);
}

function parseCookies(req) {
    const header = req.headers.cookie || "";
    const out = {};
    for (const part of header.split(";")) {
        const idx = part.indexOf("=");
        if (idx > -1) {
            out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
        }
    }
    return out;
}

function formatPublicUser(user) {
    const posts = readPosts();
    const postCount = posts.filter((p) => p.authorEmail === user.email).length;
    return {
        name: user.name,
        email: user.email,
        status: user.status || "Online",
        createdAt: user.createdAt,
        postCount
    };
}

function getCurrentUser(req) {
    const cookies = parseCookies(req);
    const email = normalizeHandle(cookies.streamapp_user || "");
    if (!email || !email.endsWith(DOMAIN_SUFFIX)) return null;
    const user = readUsers().find((u) => u.email === email);
    if (!user) return null;
    return formatPublicUser(user);
}

function setUserCookie(res, email) {
    res.setHeader(
        "Set-Cookie",
        `streamapp_user=${encodeURIComponent(email)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000`
    );
}

function clearUserCookie(res) {
    res.setHeader(
        "Set-Cookie",
        "streamapp_user=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"
    );
}

app.get("/api/auth/me", (req, res) => {
    res.json({ user: getCurrentUser(req) });
});

app.post("/api/auth/register", (req, res) => {
    const displayName = String(req.body.name || "").trim().slice(0, 32);
    const email = normalizeHandle(req.body.email || displayName);
    const password = String(req.body.password || "");

    const localPart = email.split("@")[0] || "";
    if (!/^[a-z0-9._-]{2,24}$/.test(localPart) || !email.endsWith(DOMAIN_SUFFIX)) {
        return res.status(400).json({
            error: "Use 2-24 letters/numbers ending in @StreamApp2026.com."
        });
    }
    if (password.length < 4) {
        return res.status(400).json({ error: "Password must be at least 4 characters." });
    }

    const users = readUsers();
    if (users.some((u) => u.email === email)) {
        return res.status(409).json({ error: "That @StreamApp2026.com account already exists." });
    }

    const newUser = {
        id: Date.now().toString(),
        name: displayName || localPart,
        email,
        status: "Online",
        passwordHash: hashPassword(password),
        createdAt: new Date().toISOString()
    };

    users.push(newUser);
    writeUsers(users);
    setUserCookie(res, email);

    res.status(201).json({ user: formatPublicUser(newUser) });
});

app.post("/api/auth/login", (req, res) => {
    const email = normalizeHandle(req.body.email);
    const password = String(req.body.password || "");

    const user = readUsers().find((u) => u.email === email);
    if (!user || !verifyPassword(password, user.passwordHash)) {
        return res.status(401).json({ error: "Invalid @StreamApp2026.com account or password." });
    }

    setUserCookie(res, user.email);
    res.json({ user: formatPublicUser(user) });
});

app.post("/api/auth/status", (req, res) => {
    const current = getCurrentUser(req);
    if (!current) {
        return res.status(401).json({ error: "Sign in first to update your status." });
    }

    const nextStatus = String(req.body.status || "").trim().slice(0, 80);
    if (!nextStatus) {
        return res.status(400).json({ error: "Status cannot be empty." });
    }

    const users = readUsers();
    const idx = users.findIndex((u) => u.email === current.email);
    if (idx === -1) {
        return res.status(404).json({ error: "User not found." });
    }

    users[idx].status = nextStatus;
    writeUsers(users);
    res.json({ user: formatPublicUser(users[idx]) });
});

app.post("/api/auth/logout", (_, res) => {
    clearUserCookie(res);
    res.json({ ok: true });
});

app.get("/stream/:filename", (req, res) => {
    const safeFile = path.basename(req.params.filename);
    const filePath = path.join(uploadDir, safeFile);

    if (!fs.existsSync(filePath)) {
        return res.status(404).send("Media not found.");
    }

    const ext = path.extname(safeFile).toLowerCase();
    const contentType = mimeTypes[ext] || "application/octet-stream";
    const stat = fs.statSync(filePath);
    const fileSize = stat.size;
    const range = req.headers.range;

    if (!range) {
        res.writeHead(200, {
            "Content-Length": fileSize,
            "Content-Type": contentType,
            "Accept-Ranges": "bytes"
        });
        fs.createReadStream(filePath).pipe(res);
        return;
    }

    const parts = range.replace(/bytes=/, "").split("-");
    const start = parseInt(parts[0], 10);
    const end = parts[1] ? parseInt(parts[1], 10) : fileSize - 1;

    if (isNaN(start) || isNaN(end) || start > end || end >= fileSize) {
        return res.status(416).set("Content-Range", `bytes */${fileSize}`).end();
    }

    const chunkSize = end - start + 1;
    res.writeHead(206, {
        "Content-Range": `bytes ${start}-${end}/${fileSize}`,
        "Accept-Ranges": "bytes",
        "Content-Length": chunkSize,
        "Content-Type": contentType
    });

    fs.createReadStream(filePath, { start, end }).pipe(res);
});

app.get("/api/posts", (req, res) => {
    const q = (req.query.q || "").trim().toLowerCase();
    const sort = (req.query.sort || "latest").toLowerCase();
    let posts = readPosts();

    if (q) {
        posts = posts.filter((item) =>
            (item.note || "").toLowerCase().includes(q) ||
            (item.author || "").toLowerCase().includes(q) ||
            (item.authorEmail || "").toLowerCase().includes(q) ||
            (item.fileName || "").toLowerCase().includes(q)
        );
    }

    if (sort === "top") {
        posts.sort((a, b) => (b.likes.length + b.comments.length) - (a.likes.length + a.comments.length));
    }

    res.json(posts);
});

app.post("/api/posts", upload.single("photo"), (req, res) => {
    const currentUser = getCurrentUser(req);
    if (!currentUser) {
        return res.status(401).json({ error: "Sign up or sign in with @StreamApp2026.com first." });
    }

    const note = (req.body.note || "").trim();
    if (!note && !req.file) {
        return res.status(400).json({ error: "Provide a note or a photo/video." });
    }

    const posts = readPosts();
    const newPost = {
        id: Date.now().toString(),
        author: currentUser.name,
        authorEmail: currentUser.email,
        note,
        fileName: req.file ? req.file.originalname : null,
        fileUrl: req.file ? `/uploads/${req.file.filename}` : null,
        createdAt: new Date().toISOString(),
        likes: [],
        comments: []
    };

    posts.unshift(newPost);
    writePosts(posts);
    res.status(201).json(newPost);
});

app.post("/api/posts/:id/like", (req, res) => {
    const currentUser = getCurrentUser(req);
    if (!currentUser) {
        return res.status(401).json({ error: "Sign in to like posts." });
    }

    const posts = readPosts();
    const post = posts.find((p) => p.id === req.params.id);
    if (!post) return res.status(404).json({ error: "Post not found." });

    const idx = post.likes.indexOf(currentUser.email);
    if (idx > -1) {
        post.likes.splice(idx, 1);
    } else {
        post.likes.push(currentUser.email);
    }

    writePosts(posts);
    res.json(post);
});

app.post("/api/posts/:id/comments", (req, res) => {
    const currentUser = getCurrentUser(req);
    if (!currentUser) {
        return res.status(401).json({ error: "Sign in to comment." });
    }

    const text = String(req.body.text || "").trim().slice(0, 240);
    if (!text) {
        return res.status(400).json({ error: "Comment cannot be empty." });
    }

    const posts = readPosts();
    const post = posts.find((p) => p.id === req.params.id);
    if (!post) return res.status(404).json({ error: "Post not found." });

    post.comments.push({
        id: Date.now().toString(),
        author: currentUser.name,
        authorEmail: currentUser.email,
        text,
        createdAt: new Date().toISOString()
    });

    writePosts(posts);
    res.status(201).json(post);
});

app.listen(PORT, () => {
    console.log(`Server running at http://localhost:${PORT}`);
});

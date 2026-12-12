const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const PORT = Number(process.env.PORT) || 3000;
const PUBLIC_DIR = path.join(__dirname, "public");
const DATA_DIR = path.join(__dirname, "data");
const DB_FILE = path.join(DATA_DIR, "db.json");
const sessions = new Map();

function passwordHash(password) {
    return crypto.createHash("sha256").update(password).digest("hex");
}

function ensureDatabase() {
    fs.mkdirSync(DATA_DIR, { recursive: true });

    if (!fs.existsSync(DB_FILE)) {
        const now = new Date().toISOString();

        const initial = {
            users: [
                {
                    id: 1,
                    name: "System Administrator",
                    username: "admin",
                    password: passwordHash("admin123"),
                    role: "admin"
                },
                {
                    id: 2,
                    name: "Juan Dela Cruz",
                    username: "student",
                    password: passwordHash("student123"),
                    role: "student"
                }
            ],
            enrollments: [
                {
                    id: 1,
                    studentId: 2,
                    studentName: "Juan Dela Cruz",
                    course: "BS Information Systems",
                    yearLevel: "1st Year",
                    schoolYear: "2026-2027",
                    status: "Pending",
                    createdAt: now
                }
            ],
            notifications: [],
            activityLogs: [
                {
                    id: 1,
                    user: "System",
                    action: "System initialized",
                    createdAt: now
                }
            ],
            nextEnrollmentId: 2,
            nextNotificationId: 1,
            nextLogId: 2
        };

        fs.writeFileSync(DB_FILE, JSON.stringify(initial, null, 2));
    }
}

function readDb() {
    ensureDatabase();
    return JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
}

function writeDb(db) {
    fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2));
}

function logActivity(db, user, action) {
    db.activityLogs.unshift({
        id: db.nextLogId++,
        user,
        action,
        createdAt: new Date().toISOString()
    });

    db.activityLogs = db.activityLogs.slice(0, 100);
}

function sendJson(res, status, data) {
    res.writeHead(status, {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store"
    });

    res.end(JSON.stringify(data));
}

function readBody(req) {
    return new Promise((resolve, reject) => {
        let body = "";

        req.on("data", chunk => {
            body += chunk;

            if (body.length > 1000000) {
                reject(new Error("Request body too large"));
                req.destroy();
            }
        });

        req.on("end", () => {
            try {
                resolve(body ? JSON.parse(body) : {});
            } catch {
                reject(new Error("Invalid JSON body"));
            }
        });

        req.on("error", reject);
    });
}

function getSession(req) {
    const cookie = req.headers.cookie || "";
    const match = cookie.match(/(?:^|;\s*)campus_session=([a-f0-9]+)/);

    return match ? sessions.get(match[1]) : null;
}

function requireUser(req, res, role) {
    const user = getSession(req);

    if (!user) {
        sendJson(res, 401, {
            error: "Please log in first."
        });
        return null;
    }

    if (role && user.role !== role) {
        sendJson(res, 403, {
            error: "You do not have permission to do that."
        });
        return null;
    }

    return user;
}

function serveStatic(req, res, pathname) {
    let requested;

    try {
        requested = pathname === "/"
            ? "index.html"
            : decodeURIComponent(pathname.slice(1));
    } catch {
        res.writeHead(400);
        res.end("Invalid URL");
        return;
    }

    const filePath = path.resolve(PUBLIC_DIR, requested);

    if (!filePath.startsWith(PUBLIC_DIR + path.sep)) {
        res.writeHead(403);
        res.end("Forbidden");
        return;
    }

    fs.readFile(filePath, (err, content) => {
        if (err) {
            res.writeHead(404);
            res.end("Not found");
            return;
        }

        const ext = path.extname(filePath).toLowerCase();

        const types = {
            ".html": "text/html",
            ".css": "text/css",
            ".js": "application/javascript",
            ".json": "application/json"
        };

        res.writeHead(200, {
            "Content-Type":
                (types[ext] || "application/octet-stream") + "; charset=utf-8"
        });

        res.end(content);
    });
}

async function handleApi(req, res, pathname) {
    if (req.method === "POST" && pathname === "/api/login") {
        const body = await readBody(req);
        const db = readDb();

        const user = db.users.find(u =>
            u.username === String(body.username || "").trim() &&
            u.password === passwordHash(String(body.password || ""))
        );

        if (!user) {
            return sendJson(res, 401, {
                error: "Incorrect username or password."
            });
        }

        const token = crypto.randomBytes(24).toString("hex");

        const safeUser = {
            id: user.id,
            name: user.name,
            username: user.username,
            role: user.role
        };

        sessions.set(token, safeUser);

        logActivity(db, user.username, "Logged in");
        writeDb(db);

        res.writeHead(200, {
            "Content-Type": "application/json; charset=utf-8",
            "Set-Cookie":
                `campus_session=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=86400`
        });

        return res.end(JSON.stringify({ user: safeUser }));
    }

    if (req.method === "POST" && pathname === "/api/logout") {
        const cookie = req.headers.cookie || "";
        const match = cookie.match(/(?:^|;\s*)campus_session=([a-f0-9]+)/);

        const user = getSession(req);

        if (match) {
            sessions.delete(match[1]);
        }

        if (user) {
            const db = readDb();
            logActivity(db, user.username, "Logged out");
            writeDb(db);
        }

        res.writeHead(200, {
            "Content-Type": "application/json; charset=utf-8",
            "Set-Cookie":
                "campus_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"
        });

        return res.end(JSON.stringify({
            message: "Logged out."
        }));
    }

    const user = requireUser(req, res);

    if (!user) return;

    if (req.method === "GET" && pathname === "/api/me") {
        return sendJson(res, 200, { user });
    }

    if (req.method === "GET" && pathname === "/api/dashboard") {
        const db = readDb();

        const visible = user.role === "admin"
            ? db.enrollments
            : db.enrollments.filter(e => e.studentId === user.id);

        return sendJson(res, 200, {
            total: visible.length,
            pending: visible.filter(e => e.status === "Pending").length,
            approved: visible.filter(e => e.status === "Approved").length,
            rejected: visible.filter(e => e.status === "Rejected").length
        });
    }

    if (req.method === "GET" && pathname === "/api/enrollments") {
        const db = readDb();

        const rows = user.role === "admin"
            ? db.enrollments
            : db.enrollments.filter(e => e.studentId === user.id);

        return sendJson(res, 200, { enrollments: rows });
    }

    if (req.method === "POST" && pathname === "/api/enrollments") {
        if (user.role !== "student") {
            return sendJson(res, 403, {
                error: "Only students can submit applications."
            });
        }

        const body = await readBody(req);

        const course = String(body.course || "").trim();
        const yearLevel = String(body.yearLevel || "").trim();
        const schoolYear = String(body.schoolYear || "").trim();

        if (!course || !yearLevel || !schoolYear) {
            return sendJson(res, 400, {
                error: "Please complete all enrollment fields."
            });
        }

        const db = readDb();
        const student = db.users.find(u => u.id === user.id);

        const enrollment = {
            id: db.nextEnrollmentId++,
            studentId: user.id,
            studentName: student.name,
            course: course.slice(0, 100),
            yearLevel: yearLevel.slice(0, 30),
            schoolYear: schoolYear.slice(0, 20),
            status: "Pending",
            createdAt: new Date().toISOString()
        };

        db.enrollments.unshift(enrollment);

        db.notifications.unshift({
            id: db.nextNotificationId++,
            userId: user.id,
            message: "Your enrollment application was submitted and is pending review.",
            createdAt: new Date().toISOString(),
            read: false
        });

        logActivity(db, user.username, `Submitted enrollment #${enrollment.id}`);

        writeDb(db);

        return sendJson(res, 201, { enrollment });
    }

    if (req.method === "PATCH" && pathname.startsWith("/api/enrollments/")) {
        if (user.role !== "admin") {
            return sendJson(res, 403, {
                error: "Only administrators can update enrollment status."
            });
        }

        const id = Number(pathname.split("/").pop());
        const body = await readBody(req);

        if (!["Pending", "Approved", "Rejected"].includes(body.status)) {
            return sendJson(res, 400, {
                error: "Invalid status."
            });
        }

        const db = readDb();
        const enrollment = db.enrollments.find(e => e.id === id);

        if (!enrollment) {
            return sendJson(res, 404, {
                error: "Enrollment not found."
            });
        }

        enrollment.status = body.status;

        db.notifications.unshift({
            id: db.nextNotificationId++,
            userId: enrollment.studentId,
            message: `Your enrollment application #${id} is now ${body.status}.`,
            createdAt: new Date().toISOString(),
            read: false
        });

        logActivity(
            db,
            user.username,
            `Changed enrollment #${id} status to ${body.status}`
        );

        writeDb(db);

        return sendJson(res, 200, { enrollment });
    }

    if (req.method === "GET" && pathname === "/api/notifications") {
        const db = readDb();

        const rows = user.role === "admin"
            ? db.notifications
            : db.notifications.filter(n => n.userId === user.id);

        return sendJson(res, 200, { notifications: rows });
    }

    if (req.method === "GET" && pathname === "/api/activity") {
        const db = readDb();

        return sendJson(res, 200, {
            activityLogs: user.role === "admin"
                ? db.activityLogs
                : db.activityLogs.filter(a => a.user === user.username)
        });
    }

    return sendJson(res, 404, {
        error: "API route not found."
    });
}

const server = http.createServer(async (req, res) => {
    try {
        const url = new URL(
            req.url,
            `http://${req.headers.host || "localhost"}`
        );

        if (url.pathname.startsWith("/api/")) {
            await handleApi(req, res, url.pathname);
        } else if (req.method === "GET") {
            serveStatic(req, res, url.pathname);
        } else {
            sendJson(res, 405, {
                error: "Method not allowed."
            });
        }
    } catch (error) {
        console.error(error);

        if (!res.headersSent) {
            sendJson(res, 500, {
                error: "Server error. Please check the terminal."
            });
        } else {
            res.end();
        }
    }
});

ensureDatabase();

server.listen(PORT, "0.0.0.0", () => {
    console.log(`Campus Enrollment System is running on port ${PORT}`);
    console.log("Demo admin: admin / admin123");
    console.log("Demo student: student / student123");
});
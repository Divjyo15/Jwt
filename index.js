const express = require("express");
const jwt = require("jsonwebtoken");
require("dotenv").config();

const app = express();

app.use(express.json());


// =======================
// LOGIN
// =======================

app.post("/login", (req, res) => {

    const { username, password } = req.body;

    // Temporary user verification
    if (username !== "divya" || password !== "1234") {
        return res.status(401).json({
            message: "Invalid username or password"
        });
    }

    // Create Access Token
    const accessToken = jwt.sign(
        { username: username },
        process.env.ACCESS_SECRET,
        { expiresIn: "15m" }
    );

    // Create Refresh Token
    const refreshToken = jwt.sign(
        { username: username },
        process.env.REFRESH_SECRET,
        { expiresIn: "7d" }
    );

    res.json({
        accessToken,
        refreshToken
    });
});


// =======================
// AUTHENTICATION MIDDLEWARE
// =======================

function authenticateToken(req, res, next) {

    const authHeader = req.headers.authorization;

    const token = authHeader && authHeader.split(" ")[1];

    if (!token) {
        return res.status(401).json({
            message: "Access token required"
        });
    }

    try {

        const decoded = jwt.verify(
            token,
            process.env.ACCESS_SECRET
        );

        req.user = decoded;

        next();

    } catch (error) {

        return res.status(401).json({
            message: "Access token expired or invalid"
        });

    }
}


// =======================
// PROTECTED ROUTE
// =======================

app.get("/profile", authenticateToken, (req, res) => {

    res.json({
        message: "Welcome to your profile",
        user: req.user
    });

});


// =======================
// REFRESH TOKEN
// =======================

app.post("/refresh", (req, res) => {

    const { refreshToken } = req.body;

    if (!refreshToken) {
        return res.status(401).json({
            message: "Refresh token required"
        });
    }

    try {

        const decoded = jwt.verify(
            refreshToken,
            process.env.REFRESH_SECRET
        );

        const newAccessToken = jwt.sign(
            { username: decoded.username },
            process.env.ACCESS_SECRET,
            { expiresIn: "15m" }
        );

        res.json({
            accessToken: newAccessToken
        });

    } catch (error) {

        return res.status(403).json({
            message: "Invalid or expired refresh token"
        });

    }

});


// =======================
// SERVER
// =======================

app.listen(3000, () => {
    console.log("Server running on port 3000");
});
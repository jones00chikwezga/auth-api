const jwt = require("jsonwebtoken");
const sendError = require("../utils/sendError");

function verifyToken(req, res, next) {
  const header = req.headers.authorization;

  // 1. The header must look like: Bearer <token>
  if (!header || !header.startsWith("Bearer ")) {
    return sendError(res, 401, "AUTH_TOKEN_REQUIRED", "Access denied. No token provided");
  }

  const token = header.split(" ")[1];

  // 2. Check the token is genuine and not expired
  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    req.userId = decoded.userId; // remember who is calling
    next();                      // continue to the route
  } catch (err) {
    return sendError(res, 401, "AUTH_TOKEN_INVALID", "Invalid or expired token");
  }
}

module.exports = verifyToken;

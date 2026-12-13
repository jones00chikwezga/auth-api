const User = require("../models/User");
const sendError = require("../utils/sendError");

async function requireAdmin(req, res, next) {
  try {
    const user = await User.findById(req.userId).select("role status");

    if (!user) {
      return sendError(res, 401, "AUTH_USER_NOT_FOUND", "Authenticated user no longer exists");
    }

    if (user.status === false) {
      return sendError(res, 403, "ACCOUNT_INACTIVE", "This account is inactive");
    }

    if (user.role !== "admin") {
      return sendError(res, 403, "ADMIN_ACCESS_REQUIRED", "Administrator access is required");
    }

    return next();
  } catch (err) {
    console.error("Admin authorization failed:", err);
    return sendError(res, 500, "INTERNAL_SERVER_ERROR", "Server error");
  }
}

module.exports = requireAdmin;

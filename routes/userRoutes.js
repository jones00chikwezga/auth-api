const express = require("express");
const bcrypt = require("bcrypt");
const User = require("../models/User");
const issueOtp = require("../utils/issueOtp");
const normalizePhone = require("../utils/normalizePhone");
const router = express.Router();

router.post("/", async (req, res) => {
  try {
    const { username, email, phone, password } = req.body;

    // 1. Validation
    const errors = [];
    if (!username || !/^[a-zA-Z0-9_]{3,20}$/.test(username))
      errors.push("username must be 3-20 characters: letters, numbers, underscore only");
    if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) errors.push("a valid email is required");    
    const normalizedPhone = normalizePhone(phone);
    if (!normalizedPhone) errors.push("a valid phone number is required (e.g. 0888345995 or +265888345995)");    if (!password || password.length < 8) errors.push("password must be at least 8 characters");

    if (errors.length > 0) {
      return res.status(400).json({ success: false, errors });
    }

    // 2. Duplicate check (now includes username)
    const existing = await User.findOne({
      $or: [
        { email: email.toLowerCase() },
        { phone: normalizedPhone },
        { username: username.toLowerCase() },
      ],
    });
    if (existing) {
      return res.status(409).json({ success: false, message: "Username, email or phone already registered" });
    }

        // 3. Hash and save
    const passwordHash = await bcrypt.hash(password, 10);
    const user = await User.create({ username, email, phone: normalizedPhone, passwordHash });
    // 4. Send the verification code
    await issueOtp(user, "verify_email", "Verify your email");

    return res.status(201).json({
      success: true,
      message: "User created. Check your email for the verification code.",
      user: { id: user._id, username: user.username, email: user.email, phone: user.phone },
    });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ success: false, message: "Server error" });
  }
});

module.exports = router;
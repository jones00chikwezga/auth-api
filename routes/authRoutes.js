const express = require("express");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const User = require("../models/User");
const crypto = require("crypto");
const Otp = require("../models/Otp");
const router = express.Router();
const sendEmail = require("../utils/sendEmail");
const verifyToken = require("../middleware/verifyToken");
const issueOtp = require("../utils/issueOtp");

router.post("/login", async (req, res) => {
  try {
    const { identifier, password } = req.body;

    if (!identifier || !password) {
      return res.status(400).json({
        success: false,
        message: "identifier and password are required",
      });
    }

    const id = identifier.trim().toLowerCase();
    const user = await User.findOne({
    $or: [{ email: id }, { phone: id }, { username: id }],
    });

    const passwordMatches = user
      ? await bcrypt.compare(password, user.passwordHash)
      : false;

    if (!passwordMatches) {
      return res.status(401).json({
        success: false,
        message: "Invalid credentials",
      });
    }
    if (!user.isVerified) {
      return res.status(403).json({
        success: false,
        message: "Please verify your email before logging in",
      });
    }
    const token = jwt.sign({ userId: user._id }, process.env.JWT_SECRET, {
      expiresIn: "1h",
    });

    return res.status(200).json({
      success: true,
      message: "Login successful",
      token,
      user: {
        id: user._id,
        firstname: user.firstname,
        lastname: user.lastname,
        email: user.email,
        phone: user.phone,
      },
    });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ success: false, message: "Server error" });
  }
});
router.post("/forgot-password", async (req, res) => {
  try {
    const { identifier } = req.body;

    // 1. Validation
    if (!identifier) {
      return res.status(400).json({
        success: false,
        message: "identifier (email or phone) is required",
      });
    }

    // 2. Find the user
    const id = identifier.trim();
    const user = await User.findOne({
      $or: [{ email: id.toLowerCase() }, { phone: id }],
    });

    // 3. If the user exists, create and "send" an OTP
        if (user) {
      await issueOtp(user, "reset_password", "Your password reset code");
    }

    // 4. Same response whether or not the user exists
    return res.status(200).json({
      success: true,
      message: "If the account exists, an OTP has been sent",
    });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ success: false, message: "Server error" });
  }
});
router.post("/reset-password", async (req, res) => {
  try {
    const { identifier, otp, newPassword } = req.body;

    // 1. Validation
    if (!identifier || !otp || !newPassword) {
      return res.status(400).json({
        success: false,
        message: "identifier, otp and newPassword are required",
      });
    }
    if (newPassword.length < 8) {
      return res.status(400).json({
        success: false,
        message: "newPassword must be at least 8 characters",
      });
    }

    // 2. Find the user
    const id = identifier.trim();
    const user = await User.findOne({
      $or: [{ email: id.toLowerCase() }, { phone: id }],
    });

    // 3. Find that user's OTP record
const otpRecord = user ? await Otp.findOne({ userId: user._id, purpose: "reset_password" }) : null;
    // One generic error for every failure, so nothing leaks
    const invalid = () =>
      res.status(400).json({
        success: false,
        message: "Invalid or expired OTP",
      });

    if (!user || !otpRecord) return invalid();

    // 4. Check: not used, not expired, not too many attempts
    if (otpRecord.used) return invalid();
    if (otpRecord.expiresAt < new Date()) return invalid();
    if (otpRecord.attempts >= 5) return invalid();

    // 5. Compare the OTP with the stored hash
    const otpMatches = await bcrypt.compare(String(otp), otpRecord.otpHash);

    if (!otpMatches) {
      otpRecord.attempts += 1;
      await otpRecord.save();
      return invalid();
    }

    // 6. Save the new password and burn the OTP
    user.passwordHash = await bcrypt.hash(newPassword, 10);
    await user.save();

    otpRecord.used = true;
    await otpRecord.save();

    return res.status(200).json({
      success: true,
      message: "Password reset successful",
    });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ success: false, message: "Server error" });
  }
});
router.post("/change-password", verifyToken, async (req, res) => {
  try {
    const { currentPassword, newPassword } = req.body;

    // 1. Validation
    if (!currentPassword || !newPassword) {
      return res.status(400).json({
        success: false,
        message: "currentPassword and newPassword are required",
      });
    }
    if (newPassword.length < 8) {
      return res.status(400).json({
        success: false,
        message: "newPassword must be at least 8 characters",
      });
    }
    if (currentPassword === newPassword) {
      return res.status(400).json({
        success: false,
        message: "newPassword must be different from the current password",
      });
    }

    // 2. Find the logged-in user (id came from the token)
    const user = await User.findById(req.userId);
    if (!user) {
      return res.status(401).json({
        success: false,
        message: "User no longer exists",
      });
    }

    // 3. Check the current password
    const matches = await bcrypt.compare(currentPassword, user.passwordHash);
    if (!matches) {
      return res.status(400).json({
        success: false,
        message: "Current password is incorrect",
      });
    }

    // 4. Save the new password
    user.passwordHash = await bcrypt.hash(newPassword, 10);
    await user.save();

    // 5. Optional: email the owner so they notice if it wasn't them
    try {
      await sendEmail(
        user.email,
        "Your password was changed",
        "Your password was just changed. If this wasn't you, reset your password immediately."
      );
    } catch (mailErr) {
      console.error("Email failed:", mailErr.message);
    }

    return res.status(200).json({
      success: true,
      message: "Password changed successfully",
    });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ success: false, message: "Server error" });
  }
});
router.post("/verify-email", async (req, res) => {
  try {
    const { email, otp } = req.body;
    if (!email || !otp) {
      return res.status(400).json({ success: false, message: "email and otp are required" });
    }

    const invalid = () =>
      res.status(400).json({ success: false, message: "Invalid or expired code" });

    const user = await User.findOne({ email: email.trim().toLowerCase() });
    if (!user) return invalid();

    if (user.isVerified) {
      return res.status(200).json({ success: true, message: "Email already verified" });
    }

    const record = await Otp.findOne({ userId: user._id, purpose: "verify_email" });
    if (!record || record.used || record.expiresAt < new Date() || record.attempts >= 5) {
      return invalid();
    }

    const matches = await bcrypt.compare(String(otp), record.otpHash);
    if (!matches) {
      record.attempts += 1;
      await record.save();
      return invalid();
    }

    user.isVerified = true;
    await user.save();
    record.used = true;
    await record.save();

    return res.status(200).json({ success: true, message: "Email verified successfully" });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ success: false, message: "Server error" });
  }
});
router.post("/resend-verification", async (req, res) => {
  try {
    const { email } = req.body;
    if (!email) {
      return res.status(400).json({ success: false, message: "email is required" });
    }

    const user = await User.findOne({ email: email.trim().toLowerCase() });
    if (user && !user.isVerified) {
      await issueOtp(user, "verify_email", "Verify your email");
    }

    return res.status(200).json({
      success: true,
      message: "If the account exists and is unverified, a new code has been sent",
    });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ success: false, message: "Server error" });
  }
});
module.exports = router;
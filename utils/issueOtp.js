const crypto = require("crypto");
const bcrypt = require("bcrypt");
const Otp = require("../models/Otp");
const sendEmail = require("./sendEmail");

async function issueOtp(user, purpose, subject) {
  await Otp.deleteMany({ userId: user._id, purpose });

  const otp = crypto.randomInt(100000, 1000000).toString();
  const otpHash = await bcrypt.hash(otp, 10);

  await Otp.create({
    userId: user._id,
    purpose,
    otpHash,
    expiresAt: new Date(Date.now() + 10 * 60 * 1000),
  });

  try {
    await sendEmail(user.email, subject, `Your code is ${otp}. It expires in 10 minutes. If you did not request this, ignore this email.`);
  } catch (err) {
    console.error("Email failed:", err.message);
  }
}

module.exports = issueOtp;
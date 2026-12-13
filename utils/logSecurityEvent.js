const SecurityEvent = require("../models/SecurityEvent");

async function logSecurityEvent(userId, eventType) {
  try {
    await SecurityEvent.create({ userId, eventType });
  } catch (err) {
    // Keep the auth response consistent if event logging is temporarily unavailable.
    console.error("Security event logging failed:", err.message);
  }
}

module.exports = logSecurityEvent;

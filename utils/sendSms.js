async function sendSms(to, message) {
  // Phase 1: keep SMS local while developing; a provider can replace this later.
  if (process.env.NODE_ENV === "production") {
    throw new Error("SMS provider is not configured");
  }

  console.log(`[mock-sms] To: ${to} | ${message}`);
}

module.exports = sendSms;

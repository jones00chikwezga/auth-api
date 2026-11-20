const { parsePhoneNumberFromString } = require("libphonenumber-js");

// Returns the number in +265... format, or null if it is not a valid phone number
function normalizePhone(input, defaultCountry = "MW") {
  if (typeof input !== "string") return null; // JSON numbers lose the leading 0
  const parsed = parsePhoneNumberFromString(input.trim(), defaultCountry);
  if (!parsed || !parsed.isValid()) return null;
  return parsed.number; // e.g. +265888345995
}

module.exports = normalizePhone;
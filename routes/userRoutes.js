const express = require("express");
const bcrypt = require("bcrypt");
const User = require("../models/User");
const issueOtp = require("../utils/issueOtp");
const normalizePhone = require("../utils/normalizePhone");
const verifyToken = require("../middleware/verifyToken");
const sendError = require("../utils/sendError");
const router = express.Router();

function normalizeMeterNumbers(values) {
  if (!Array.isArray(values)) return { error: "meternumbers must be an array of 11-digit strings" };
  const meternumbers = values.map((value) => typeof value === "string" ? value.trim() : "");
  if (meternumbers.some((value) => !/^\d{11}$/.test(value))) {
    return { error: "each meternumbers entry must contain exactly 11 digits" };
  }
  if (new Set(meternumbers).size !== meternumbers.length) {
    return { error: "meternumbers cannot contain duplicates" };
  }
  return { meternumbers };
}

router.get("/me", verifyToken, async (req, res) => {
  try {
    const user = await User.findById(req.userId).select(
      "username email phone firstname lastname gender district location pushToken deviceType subscribed status meternumbers platform isVerified createdAt updatedAt"
    );
    if (!user) {
      return sendError(res, 404, "USER_NOT_FOUND", "User account was not found");
    }

    return res.status(200).json({
      success: true,
      user: {
        id: user._id,
        username: user.username,
        email: user.email,
        phone: user.phone,
        firstname: user.firstname,
        lastname: user.lastname,
        gender: user.gender,
        district: user.district,
        location: user.location,
        pushToken: user.pushToken,
        deviceType: user.deviceType,
        subscribed: user.subscribed,
        status: user.status,
        meternumbers: user.meternumbers,
        platform: user.platform,
        isVerified: user.isVerified,
        createdAt: user.createdAt,
        updatedAt: user.updatedAt,
      },
    });
  } catch (err) {
    console.error(err);
    return sendError(res, 500, "INTERNAL_SERVER_ERROR", "Server error");
  }
});

router.put("/me/meternumbers", verifyToken, async (req, res) => {
  try {
    const fields = Object.keys(req.body || {});
    if (fields.length !== 1 || fields[0] !== "meternumbers") {
      return sendError(res, 400, "VALIDATION_ERROR", "Provide only the meternumbers array");
    }

    const normalized = normalizeMeterNumbers(req.body.meternumbers);
    if (normalized.error) return sendError(res, 400, "VALIDATION_ERROR", normalized.error);
    const { meternumbers } = normalized;

    const user = await User.findById(req.userId);
    if (!user) {
      return sendError(res, 404, "USER_NOT_FOUND", "User account was not found");
    }

    user.meternumbers = meternumbers;
    await user.save();

    return res.status(200).json({
      success: true,
      message: "Meter numbers updated successfully",
      meternumbers: user.meternumbers,
    });
  } catch (err) {
    console.error(err);
    return sendError(res, 500, "INTERNAL_SERVER_ERROR", "Server error");
  }
});

// Add meter numbers without replacing the user's existing list.
router.patch("/me/meternumbers", verifyToken, async (req, res) => {
  try {
    const fields = Object.keys(req.body || {});
    if (fields.length !== 1 || !["meternumber", "meternumbers"].includes(fields[0])) {
      return sendError(res, 400, "VALIDATION_ERROR", "Provide only the meternumbers array");
    }

    const submitted = req.body.meternumbers ?? req.body.meternumber;
    if (submitted === undefined || (Array.isArray(submitted) && submitted.length === 0)) {
      return sendError(res, 400, "VALIDATION_ERROR", "Provide at least one meter number");
    }
    const normalized = normalizeMeterNumbers(Array.isArray(submitted) ? submitted : [submitted]);
    if (normalized.error) return sendError(res, 400, "VALIDATION_ERROR", normalized.error);
    const { meternumbers } = normalized;

    const user = await User.findById(req.userId);
    if (!user) {
      return sendError(res, 404, "USER_NOT_FOUND", "User account was not found");
    }

    const existingMeters = new Set(user.meternumbers);
    const alreadyRegistered = meternumbers.filter((number) => existingMeters.has(number));
    if (alreadyRegistered.length) {
      return sendError(
        res,
        409,
        "RESOURCE_CONFLICT",
        "One or more meter numbers are already registered to your account",
        alreadyRegistered
      );
    }

    user.meternumbers.push(...meternumbers);
    await user.save();

    return res.status(200).json({
      success: true,
      message: "Meter numbers added successfully",
      meternumbers: user.meternumbers,
    });
  } catch (err) {
    console.error(err);
    return sendError(res, 500, "INTERNAL_SERVER_ERROR", "Server error");
  }
});

router.patch("/me", verifyToken, async (req, res) => {
  try {
    const profileFields = [
      "username", "email", "phone", "firstname", "lastname", "gender", "district",
      "location", "pushToken", "deviceType", "subscribed", "meternumbers", "platform",
    ];
    const allowedFields = [...profileFields, "deliveryMethod"];
    const fields = Object.keys(req.body || {});
    const unsupportedFields = fields.filter((field) => !allowedFields.includes(field));

    if (unsupportedFields.length > 0) {
      if (unsupportedFields.includes("status")) {
        return sendError(res, 400, "VALIDATION_ERROR", "status is managed by the system and cannot be updated here");
      }
      return sendError(res, 400, "VALIDATION_ERROR", `Only these fields are accepted: ${allowedFields.join(", ")}`);
    }
    if (!fields.some((field) => profileFields.includes(field))) {
      return sendError(res, 400, "VALIDATION_ERROR", "Provide at least one field to update");
    }

    const deliveryMethod = Object.hasOwn(req.body || {}, "deliveryMethod")
      ? req.body.deliveryMethod
      : "both";
    if (!["email", "sms", "both"].includes(deliveryMethod)) {
      return sendError(res, 400, "VALIDATION_ERROR", "deliveryMethod must be email, sms, or both");
    }

    const user = await User.findById(req.userId);
    if (!user) {
      return sendError(res, 404, "USER_NOT_FOUND", "User account was not found");
    }

    const errors = [];
    const updates = {};

    if (Object.hasOwn(req.body, "username")) {
      if (typeof req.body.username !== "string" || !/^[a-zA-Z0-9_]{3,20}$/.test(req.body.username.trim())) {
        errors.push("username must be 3-20 characters: letters, numbers, underscore only");
      } else {
        updates.username = req.body.username.trim().toLowerCase();
      }
    }

    if (Object.hasOwn(req.body, "email")) {
      const email = typeof req.body.email === "string" ? req.body.email.trim().toLowerCase() : "";
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) {
        errors.push("a valid email is required");
      } else {
        updates.email = email;
      }
    }

    if (Object.hasOwn(req.body, "phone")) {
      const phone = normalizePhone(req.body.phone);
      if (!phone) {
        errors.push("a valid phone number is required (e.g. 0888345995 or +265888345995)");
      } else {
        updates.phone = phone;
      }
    }

    for (const field of ["firstname", "lastname", "gender"]) {
      if (Object.hasOwn(req.body, field)) {
        const value = typeof req.body[field] === "string" ? req.body[field].trim() : "";
        if (!value || value.length > 60) {
          errors.push(`${field} must be a non-empty string of at most 60 characters`);
        } else {
          updates[field] = value;
        }
      }
    }

    for (const field of ["district", "location"]) {
      if (Object.hasOwn(req.body, field)) {
        const rawValue = req.body[field];
        const value = typeof rawValue === "string"
          ? rawValue.trim()
          : typeof rawValue === "number" && Number.isFinite(rawValue)
            ? String(rawValue)
            : "";
        if (!value) {
          errors.push(`${field} must be a non-empty string or number`);
        } else {
          updates[field] = value;
        }
      }
    }

    if (Object.hasOwn(req.body, "pushToken")) {
      const pushToken = typeof req.body.pushToken === "string" ? req.body.pushToken.trim() : "";
      if (!pushToken || pushToken.length > 4096) {
        errors.push("pushToken must be a non-empty string of at most 4096 characters");
      } else {
        updates.pushToken = pushToken;
      }
    }

    if (Object.hasOwn(req.body, "deviceType")) {
      const deviceType = typeof req.body.deviceType === "string" ? req.body.deviceType.trim().toLowerCase() : "";
      if (!["ios", "android", "web"].includes(deviceType)) {
        errors.push("deviceType must be ios, android, or web");
      } else {
        updates.deviceType = deviceType;
      }
    }

    if (Object.hasOwn(req.body, "subscribed")) {
      const value = req.body.subscribed;
      if (![true, false, 0, 1].includes(value)) {
        errors.push("subscribed must be a boolean or 0/1");
      } else {
        updates.subscribed = value === true || value === 1 ? 1 : 0;
      }
    }

    if (Object.hasOwn(req.body, "meternumbers")) {
      const normalized = normalizeMeterNumbers(req.body.meternumbers);
      if (normalized.error) errors.push(normalized.error);
      else updates.meternumbers = normalized.meternumbers;
    }

    if (Object.hasOwn(req.body, "platform")) {
      const platform = typeof req.body.platform === "string" ? req.body.platform.trim() : "";
      if (!platform || platform.length > 50) {
        errors.push("platform must be a non-empty string of at most 50 characters");
      } else {
        updates.platform = platform;
      }
    }

    if (errors.length > 0) {
      return sendError(res, 400, "VALIDATION_ERROR", "Please correct the profile fields", errors);
    }

    const duplicateConditions = [];
    if (updates.username) duplicateConditions.push({ username: updates.username });
    if (updates.email) duplicateConditions.push({ email: updates.email });
    if (updates.phone) duplicateConditions.push({ phone: updates.phone });
    const existing = duplicateConditions.length > 0
      ? await User.findOne({ _id: { $ne: user._id }, $or: duplicateConditions })
      : null;
    if (existing) {
      return sendError(res, 409, "RESOURCE_CONFLICT", "Username, email or phone already registered");
    }

    const emailChanged = updates.email && updates.email !== user.email;
    Object.assign(user, updates);
    if (emailChanged) user.isVerified = false;

    await user.save();
    if (emailChanged) {
      await issueOtp(user, "verify_email", "Verify your email", deliveryMethod);
    }

    return res.status(200).json({
      success: true,
      message: emailChanged
        ? `User updated. Verify your new email address with the code sent via ${deliveryMethod}.`
        : "User updated successfully",
      user: {
        id: user._id,
        username: user.username,
        email: user.email,
        phone: user.phone,
        firstname: user.firstname,
        lastname: user.lastname,
        gender: user.gender,
        district: user.district,
        location: user.location,
        pushToken: user.pushToken,
        deviceType: user.deviceType,
        subscribed: user.subscribed,
        status: user.status,
        meternumbers: user.meternumbers,
        platform: user.platform,
        isVerified: user.isVerified,
        createdAt: user.createdAt,
        updatedAt: user.updatedAt,
      },
    });
  } catch (err) {
    if (err.code === 11000) {
      return sendError(res, 409, "RESOURCE_CONFLICT", "Username, email or phone already registered");
    }
    console.error(err);
    return sendError(res, 500, "INTERNAL_SERVER_ERROR", "Server error");
  }
});

router.post("/", async (req, res) => {
  try {
    if (Object.hasOwn(req.body || {}, "status")) {
      return sendError(res, 400, "VALIDATION_ERROR", "status is managed by the system and cannot be set during registration");
    }

    const { username, email, phone, password } = req.body;
    const deliveryMethod = req.body.deliveryMethod || "both";
    if (!["email", "sms", "both"].includes(deliveryMethod)) {
      return sendError(res, 400, "VALIDATION_ERROR", "deliveryMethod must be email, sms, or both");
    }

    // 1. Validation
    const errors = [];
    if (!username || !/^[a-zA-Z0-9_]{3,20}$/.test(username))
      errors.push("username must be 3-20 characters: letters, numbers, underscore only");
    if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) errors.push("a valid email is required");    
    const normalizedPhone = normalizePhone(phone);
    if (!normalizedPhone) errors.push("a valid phone number is required (e.g. 0888345995 or +265888345995)");    if (!password || password.length < 8) errors.push("password must be at least 8 characters");

    const profile = {};
    for (const field of ["firstname", "lastname", "gender"]) {
      if (req.body[field] !== undefined) {
        const value = typeof req.body[field] === "string" ? req.body[field].trim() : "";
        if (!value || value.length > 60) {
          errors.push(`${field} must be a non-empty string of at most 60 characters`);
        } else {
          profile[field] = value;
        }
      }
    }

    for (const field of ["district", "location"]) {
      if (req.body[field] !== undefined) {
        const rawValue = req.body[field];
        const value = typeof rawValue === "string"
          ? rawValue.trim()
          : typeof rawValue === "number" && Number.isFinite(rawValue)
            ? String(rawValue)
            : "";
        if (!value) {
          errors.push(`${field} must be a non-empty string or number`);
        } else {
          profile[field] = value;
        }
      }
    }

    if (req.body.pushToken !== undefined) {
      const pushToken = typeof req.body.pushToken === "string" ? req.body.pushToken.trim() : "";
      if (!pushToken || pushToken.length > 4096) {
        errors.push("pushToken must be a non-empty string of at most 4096 characters");
      } else {
        profile.pushToken = pushToken;
      }
    }

    if (req.body.deviceType !== undefined) {
      const deviceType = typeof req.body.deviceType === "string" ? req.body.deviceType.trim().toLowerCase() : "";
      if (!["ios", "android", "web"].includes(deviceType)) {
        errors.push("deviceType must be ios, android, or web");
      } else {
        profile.deviceType = deviceType;
      }
    }

    if (req.body.subscribed !== undefined) {
      const value = req.body.subscribed;
      if (![true, false, 0, 1].includes(value)) {
        errors.push("subscribed must be a boolean or 0/1");
      } else {
        profile.subscribed = value === true || value === 1 ? 1 : 0;
      }
    }

    if (req.body.meternumbers !== undefined) {
      const normalized = normalizeMeterNumbers(req.body.meternumbers);
      if (normalized.error) errors.push(normalized.error);
      else profile.meternumbers = normalized.meternumbers;
    }

    if (req.body.platform !== undefined) {
      const platform = typeof req.body.platform === "string" ? req.body.platform.trim() : "";
      if (!platform || platform.length > 50) {
        errors.push("platform must be a non-empty string of at most 50 characters");
      } else {
        profile.platform = platform;
      }
    }

    if (errors.length > 0) {
      return sendError(res, 400, "VALIDATION_ERROR", "Please correct the registration fields", errors);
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
      return sendError(res, 409, "RESOURCE_CONFLICT", "Username, email or phone already registered");
    }

        // 3. Hash and save
    const passwordHash = await bcrypt.hash(password, 10);
    const user = await User.create({
      username,
      email,
      phone: normalizedPhone,
      passwordHash,
      ...profile,
    });
    // 4. Send the verification code
    await issueOtp(user, "verify_email", "Verify your email", deliveryMethod);

    return res.status(201).json({
      success: true,
      message: "User created. Check your selected delivery method for the verification code.",
      user: {
        id: user._id,
        username: user.username,
        email: user.email,
        phone: user.phone,
        firstname: user.firstname,
        lastname: user.lastname,
        gender: user.gender,
        district: user.district,
        location: user.location,
        pushToken: user.pushToken,
        deviceType: user.deviceType,
        subscribed: user.subscribed,
        status: user.status,
        meternumbers: user.meternumbers,
        platform: user.platform,
      },
    });
  } catch (err) {
    if (err.code === 11000) {
      return sendError(res, 409, "RESOURCE_CONFLICT", "Username, email or phone already registered");
    }
    console.error(err);
    return sendError(res, 500, "INTERNAL_SERVER_ERROR", "Server error");
  }
});

module.exports = router;

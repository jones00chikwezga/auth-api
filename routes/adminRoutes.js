const express = require("express");
const mongoose = require("mongoose");
const User = require("../models/User");
const SecurityEvent = require("../models/SecurityEvent");
const verifyToken = require("../middleware/verifyToken");
const requireAdmin = require("../middleware/requireAdmin");
const sendError = require("../utils/sendError");
const normalizePhone = require("../utils/normalizePhone");

const router = express.Router();
const PASSWORD_EVENT_TYPES = [
  "password_reset_requested",
  "password_reset_failed",
  "password_reset_completed",
  "password_changed",
];
const REPORT_TIME_ZONE = "Africa/Blantyre";
const ISO_DATE_TIME_WITH_ZONE =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?(?:Z|[+-]\d{2}:\d{2})$/i;
const LOCAL_DATE_TIME = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?$/;
const zonedDateTimeFormatter = new Intl.DateTimeFormat("en-GB", {
  timeZone: REPORT_TIME_ZONE,
  year: "numeric",
  month: "2-digit",
  day: "2-digit",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hourCycle: "h23",
});

function getZonedParts(date) {
  const values = Object.fromEntries(
    zonedDateTimeFormatter
      .formatToParts(date)
      .filter((part) => part.type !== "literal")
      .map((part) => [part.type, Number(part.value)])
  );
  return {
    year: values.year,
    month: values.month,
    day: values.day,
    hour: values.hour,
    minute: values.minute,
    second: values.second,
  };
}

function partsToUtcMilliseconds(parts) {
  return Date.UTC(
    parts.year,
    parts.month - 1,
    parts.day,
    parts.hour,
    parts.minute,
    parts.second
  );
}

function localDateTimeToUtc(value) {
  const match = LOCAL_DATE_TIME.exec(value);
  if (!match) return null;

  const [, year, month, day, hour, minute, second = "00"] = match;
  const requested = {
    year: Number(year),
    month: Number(month),
    day: Number(day),
    hour: Number(hour),
    minute: Number(minute),
    second: Number(second),
  };
  const localAsUtc = partsToUtcMilliseconds(requested);
  const normalized = new Date(localAsUtc);
  if (
    normalized.getUTCFullYear() !== requested.year ||
    normalized.getUTCMonth() + 1 !== requested.month ||
    normalized.getUTCDate() !== requested.day ||
    requested.hour > 23 ||
    requested.minute > 59 ||
    requested.second > 59
  ) {
    return null;
  }

  let utcMilliseconds = localAsUtc;
  for (let attempt = 0; attempt < 3; attempt += 1) {
    const zonedParts = getZonedParts(new Date(utcMilliseconds));
    const offset = partsToUtcMilliseconds(zonedParts) - utcMilliseconds;
    utcMilliseconds = localAsUtc - offset;
  }

  const result = new Date(utcMilliseconds);
  const actual = getZonedParts(result);
  const matchesRequested = Object.keys(requested).every(
    (key) => actual[key] === requested[key]
  );
  return matchesRequested ? result : null;
}

function parseDateTime(value) {
  if (typeof value !== "string") return null;
  if (LOCAL_DATE_TIME.test(value)) return localDateTimeToUtc(value);
  if (!ISO_DATE_TIME_WITH_ZONE.test(value)) return null;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? null : date;
}

function formatReportDateTime(date) {
  const parts = getZonedParts(date);
  const pad = (value) => String(value).padStart(2, "0");
  return `${String(parts.year).padStart(4, "0")}-${pad(parts.month)}-${pad(parts.day)}T${pad(parts.hour)}:${pad(parts.minute)}:${pad(parts.second)}`;
}

function formatReportTimestamp(date) {
  return `${formatReportDateTime(date)}.${String(date.getUTCMilliseconds()).padStart(3, "0")}`;
}

async function findUserByIdentifier(identifier) {
  if (/^[a-f\d]{24}$/i.test(identifier)) {
    return User.findById(new mongoose.Types.ObjectId(identifier));
  }
  if (identifier.includes("@")) {
    return User.findOne({ email: identifier.toLowerCase() });
  }

  const phone = normalizePhone(identifier);
  if (phone) return User.findOne({ phone });

  return User.findOne({ username: identifier.toLowerCase() });
}

router.get("/reports/password-activity", verifyToken, requireAdmin, async (req, res) => {
  try {
    const from = parseDateTime(req.query.from);
    const to = parseDateTime(req.query.to);

    if (!from || !to) {
      return sendError(
        res,
        400,
        "VALIDATION_ERROR",
        `from and to must be Malawi local date-times (for example 2026-12-13T11:00) or ISO date-times with a timezone; local times use ${REPORT_TIME_ZONE}`
      );
    }
    if (from >= to) {
      return sendError(res, 400, "VALIDATION_ERROR", "from must be earlier than to");
    }

    const match = { createdAt: { $gte: from, $lt: to } };
    const [eventCounts, customerCounts] = await Promise.all([
      SecurityEvent.aggregate([
        { $match: match },
        { $group: { _id: "$eventType", eventCount: { $sum: 1 } } },
      ]),
      SecurityEvent.aggregate([
        { $match: match },
        { $group: { _id: { eventType: "$eventType", userId: "$userId" } } },
        { $group: { _id: "$_id.eventType", uniqueCustomers: { $sum: 1 } } },
      ]),
    ]);

    const eventsByType = new Map(eventCounts.map((item) => [item._id, item.eventCount]));
    const customersByType = new Map(
      customerCounts.map((item) => [item._id, item.uniqueCustomers])
    );
    const events = PASSWORD_EVENT_TYPES.map((eventType) => ({
      eventType,
      eventCount: eventsByType.get(eventType) || 0,
      uniqueCustomers: customersByType.get(eventType) || 0,
    }));

    return res.status(200).json({
      success: true,
      range: {
        from: formatReportDateTime(from),
        to: formatReportDateTime(to),
        timeZone: REPORT_TIME_ZONE,
        toExclusive: true,
      },
      totalEvents: events.reduce((sum, item) => sum + item.eventCount, 0),
      events,
    });
  } catch (err) {
    console.error("Password activity report failed:", err);
    return sendError(res, 500, "INTERNAL_SERVER_ERROR", "Server error");
  }
});

router.post("/reports/password-activity/customer-history", verifyToken, requireAdmin, async (req, res) => {
  try {
    const identifier = typeof req.body?.identifier === "string"
      ? req.body.identifier.trim()
      : "";
    const page = req.body?.page ?? 1;
    const limit = req.body?.limit ?? 50;

    if (!identifier) {
      return sendError(res, 400, "VALIDATION_ERROR", "identifier is required");
    }
    if (!Number.isSafeInteger(page) || page < 1) {
      return sendError(res, 400, "VALIDATION_ERROR", "page must be a positive integer");
    }
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100) {
      return sendError(res, 400, "VALIDATION_ERROR", "limit must be an integer from 1 to 100");
    }

    const user = await findUserByIdentifier(identifier);
    if (!user) {
      return sendError(res, 404, "USER_NOT_FOUND", "Customer account was not found");
    }

    const filter = { userId: user._id };
    const [totalEvents, events] = await Promise.all([
      SecurityEvent.countDocuments(filter),
      SecurityEvent.find(filter)
        .select("eventType createdAt")
        .sort({ createdAt: -1, _id: -1 })
        .skip((page - 1) * limit)
        .limit(limit)
        .lean(),
    ]);

    return res.status(200).json({
      success: true,
      customerId: String(user._id),
      timeZone: REPORT_TIME_ZONE,
      pagination: {
        page,
        limit,
        totalEvents,
        totalPages: Math.ceil(totalEvents / limit),
      },
      events: events.map((event) => ({
        eventType: event.eventType,
        createdAt: formatReportTimestamp(event.createdAt),
      })),
    });
  } catch (err) {
    console.error("Customer password history report failed:", err);
    return sendError(res, 500, "INTERNAL_SERVER_ERROR", "Server error");
  }
});

module.exports = router;

const mongoose = require("mongoose");

const userSchema = new mongoose.Schema(
  {
    username: { type: String, required: true, unique: true, lowercase: true, trim: true },
    email:    { type: String, required: true, unique: true, lowercase: true, trim: true },
    phone:    { type: String, required: true, unique: true, trim: true },
    firstname: { type: String, trim: true },
    lastname: { type: String, trim: true },
    district: { type: String, trim: true },
    location: { type: String, trim: true },
    pushToken: { type: String, trim: true },
    deviceType: { type: String, enum: ["ios", "android", "web"], lowercase: true, trim: true },
    subscribed: { type: Number, enum: [0, 1], default: 0 },
    status: { type: Boolean, default: true },
    meternumbers: { type: [String], default: [] },
    platform: { type: String, trim: true },
    passwordHash: { type: String, required: true },
    isVerified: { type: Boolean, default: false },
  },
  { timestamps: true }
);

// A meter may belong to only one user. The registration/update handlers also
// validate format and report conflicts before MongoDB enforces this index.
userSchema.index({ meternumbers: 1 }, { unique: true, sparse: true });

module.exports = mongoose.model("User", userSchema);

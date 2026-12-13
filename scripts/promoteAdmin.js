const path = require("path");
const dotenv = require("dotenv");
const mongoose = require("mongoose");

dotenv.config({ path: path.join(__dirname, "..", ".env") });

const User = require("../models/User");

async function main() {
  try {
    const email = process.env.ADMIN_EMAIL?.trim().toLowerCase();
    if (!email) {
      throw new Error("Set ADMIN_EMAIL to the email of the existing account to promote");
    }
    if (!process.env.MONGO_URI) {
      throw new Error("MONGO_URI is not configured");
    }

    await mongoose.connect(process.env.MONGO_URI);

    const user = await User.findOne({ email });
    if (!user) {
      throw new Error("No account was found for that email");
    }
    if (user.status !== true) {
      throw new Error("The account must be active before it can be promoted");
    }
    if (user.isVerified !== true) {
      throw new Error("The account must be verified before it can be promoted");
    }

    if (user.role === "admin") {
      console.log("The account is already an admin.");
      return;
    }

    user.role = "admin";
    await user.save();
    console.log("Admin role granted successfully.");
  } catch (err) {
    console.error("Admin promotion failed:", err.message);
    process.exitCode = 1;
  } finally {
    if (mongoose.connection.readyState !== 0) {
      await mongoose.disconnect();
    }
  }
}

main();

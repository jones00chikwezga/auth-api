const path = require("path");
const dotenv = require("dotenv");
const mongoose = require("mongoose");

dotenv.config({ path: path.join(__dirname, "..", ".env") });

const User = require("../models/User");

async function main() {
  try {
    const email = process.env.ADMIN_EMAIL?.trim().toLowerCase();
    if (!email) {
      throw new Error("Set ADMIN_EMAIL to the email of the account to demote");
    }
    if (!process.env.MONGO_URI) {
      throw new Error("MONGO_URI is not configured");
    }

    await mongoose.connect(process.env.MONGO_URI);

    const user = await User.findOne({ email });
    if (!user) {
      throw new Error("No account was found for that email");
    }

    if (user.role !== "admin") {
      console.log("The account is already a customer.");
      return;
    }

    if (user.status === true && user.isVerified === true) {
      const otherActiveAdmins = await User.countDocuments({
        _id: { $ne: user._id },
        role: "admin",
        status: true,
        isVerified: true,
      });

      if (otherActiveAdmins === 0) {
        throw new Error("Cannot demote the last active, verified admin. Promote another admin first.");
      }
    }

    user.role = "customer";
    await user.save();
    console.log("Admin role removed successfully.");
  } catch (err) {
    console.error("Admin demotion failed:", err.message);
    process.exitCode = 1;
  } finally {
    if (mongoose.connection.readyState !== 0) {
      await mongoose.disconnect();
    }
  }
}

main();

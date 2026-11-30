require("dotenv").config();
const express = require("express");
const mongoose = require("mongoose");
const userRoutes = require("./routes/userRoutes");
const authRoutes = require("./routes/authRoutes");
const sendError = require("./utils/sendError");

const app = express();
app.use(express.json());

app.use("/users", userRoutes); // all routes in userRoutes start with /users
app.use("/auth", authRoutes); // lets Express read JSON request bodies

app.use((req, res) => {
  return sendError(res, 404, "ROUTE_NOT_FOUND", "Requested route was not found");
});

app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);

  console.error(err);
  if (err.status === 400) {
    return sendError(res, 400, "INVALID_REQUEST_BODY", "Request body must contain valid JSON");
  }
  return sendError(res, 500, "INTERNAL_SERVER_ERROR", "Server error");
});

mongoose
  .connect(process.env.MONGO_URI)
  .then(() => {
    console.log("Connected to MongoDB");
    app.listen(process.env.PORT, () =>
      console.log(`Server running on http://localhost:${process.env.PORT}`)
    );
  })
  .catch((err) => console.error("DB connection failed:", err));

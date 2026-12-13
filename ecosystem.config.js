module.exports = {
  apps: [
    {
      name: "auth-api",
      script: "server.js",
      cwd: __dirname,
      out_file: "./logs/auth-api-out.log",
      error_file: "./logs/auth-api-error.log",
      log_date_format: "YYYY-MM-DD HH:mm:ss Z",
    },
  ],
};

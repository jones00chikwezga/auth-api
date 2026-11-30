function sendError(res, status, code, message, details) {
  const error = { code, message };
  if (details !== undefined) error.details = details;

  return res.status(status).json({
    success: false,
    error,
  });
}

module.exports = sendError;

const ANY_ORIGIN = "*";

export function resolveAllowedCorsOrigin(requestOrigin, allowedOrigins) {
  if (allowedOrigins.includes(ANY_ORIGIN)) {
    return ANY_ORIGIN;
  }

  if (typeof requestOrigin !== "string" || requestOrigin.length === 0) {
    return null;
  }

  return allowedOrigins.find((allowedOrigin) => allowedOrigin === requestOrigin) ?? null;
}

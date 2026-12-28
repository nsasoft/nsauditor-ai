/** How the CLI reads an on/off environment variable. One copy, so `validate` and a scan read AI_ENABLED alike. */
export const parseBool = (val, def = false) => {
  const s = String(val ?? '').trim().replace(/^['"]+|['"]+$/g, '').toLowerCase();
  if (!s && def != null) return !!def;
  return ['true', '1', 'yes', 'on', 'y'].includes(s);
};

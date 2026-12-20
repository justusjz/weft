// Times as the browser's locale shows them; the API sends Unix seconds.

export function dateTime(unix: number): string {
  return new Date(unix * 1000).toLocaleString();
}

export function relative(unix: number, now: number): string {
  const seconds = unix - now;
  const abs = Math.abs(seconds);
  const format = new Intl.RelativeTimeFormat(undefined, { numeric: "auto" });
  if (abs < 3600) return format.format(Math.round(seconds / 60), "minute");
  if (abs < 86400) return format.format(Math.round(seconds / 3600), "hour");
  return format.format(Math.round(seconds / 86400), "day");
}

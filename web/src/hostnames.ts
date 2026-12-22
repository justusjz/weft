// The devices' names in DNS: a device called Laptop is laptop.<zone>.

// Whether a device's name can be a hostname (as valid_hostname in cert.rs,
// but for the case).
export const isHostname = (name: string) =>
  /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(name.toLowerCase());

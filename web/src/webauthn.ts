// WebAuthn between the browser and the server's JSON (webauthn-rs's: binary
// fields as unpadded base64url). Kept by hand rather than with
// PublicKeyCredential.parseCreationOptionsFromJSON, which older browsers
// lack.
import { post } from "./api";

function decode(text: string): ArrayBuffer {
  const base64 = text.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(base64 + "=".repeat((4 - (base64.length % 4)) % 4));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes.buffer;
}

function encode(buffer: ArrayBuffer | null | undefined): string | undefined {
  if (!buffer) return undefined;
  let binary = "";
  for (const byte of new Uint8Array(buffer)) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Json = any;

const credentials = (list: Json[] | undefined) =>
  list?.map((c) => ({ ...c, id: decode(c.id) }));

export const supported = () => typeof window.PublicKeyCredential === "function";

// Add a passkey for the signed-in admin, called `label`.
export async function register(label: string): Promise<void> {
  const begun = await post<{ ceremony: string; options: Json }>("passkeys/register/begin", {
    label,
  });
  const options = begun.options.publicKey;
  const credential = (await navigator.credentials.create({
    publicKey: {
      ...options,
      challenge: decode(options.challenge),
      user: { ...options.user, id: decode(options.user.id) },
      excludeCredentials: credentials(options.excludeCredentials),
    },
  })) as PublicKeyCredential | null;
  if (!credential) throw new Error("no passkey was made");
  const response = credential.response as AuthenticatorAttestationResponse;
  await post("passkeys/register/finish", {
    ceremony: begun.ceremony,
    credential: {
      id: credential.id,
      rawId: encode(credential.rawId),
      type: credential.type,
      response: {
        attestationObject: encode(response.attestationObject),
        clientDataJSON: encode(response.clientDataJSON),
        transports: response.getTransports?.() ?? undefined,
      },
      extensions: credential.getClientExtensionResults(),
    },
  });
}

// Sign in with a passkey: the server's session cookie, once it's done.
export async function signIn(): Promise<void> {
  const begun = await post<{ ceremony: string; options: Json }>("passkey-login/begin");
  const options = begun.options.publicKey;
  const credential = (await navigator.credentials.get({
    publicKey: {
      ...options,
      challenge: decode(options.challenge),
      allowCredentials: credentials(options.allowCredentials),
    },
  })) as PublicKeyCredential | null;
  if (!credential) throw new Error("no passkey was chosen");
  const response = credential.response as AuthenticatorAssertionResponse;
  await post("passkey-login/finish", {
    ceremony: begun.ceremony,
    credential: {
      id: credential.id,
      rawId: encode(credential.rawId),
      type: credential.type,
      response: {
        authenticatorData: encode(response.authenticatorData),
        clientDataJSON: encode(response.clientDataJSON),
        signature: encode(response.signature),
        userHandle: encode(response.userHandle),
      },
      extensions: credential.getClientExtensionResults(),
    },
  });
}

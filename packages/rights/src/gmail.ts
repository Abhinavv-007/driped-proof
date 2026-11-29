export interface GmailComposeInput {
  to: string;
  subject: string;
  body: string;
}

export type GmailComposeResult = { url: string } | { tooLong: true };

export function gmailComposeUrl(input: GmailComposeInput): GmailComposeResult {
  const parameters = new URLSearchParams({
    view: "cm",
    fs: "1",
    to: input.to,
    su: input.subject,
    body: input.body
  });
  const url = `https://mail.google.com/mail/?${parameters.toString()}`;
  return url.length > 8000 ? { tooLong: true } : { url };
}

export function sentMessageQuery(token: string): string {
  return `in:sent subject:"${token}"`;
}

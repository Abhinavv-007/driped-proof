import { takeCredentialFragment } from "./utils";

export const initialCredential =
  typeof window === "undefined"
    ? null
    : takeCredentialFragment(
        window.location.hash,
        window.location.pathname,
        window.location.search,
        (url) => window.history.replaceState(null, "", url)
      );

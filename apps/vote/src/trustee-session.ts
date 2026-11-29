type SessionStore = Pick<Storage, "getItem" | "setItem" | "removeItem">;

export interface TrusteeAccess {
  token: string;
  index: string;
}

function tokenKey(id: string): string {
  return `trustee:${id}`;
}

function seatKey(id: string): string {
  return `trustee-seat:${id}`;
}

export function readTrusteeAccess(
  storage: SessionStore,
  id: string,
  maxSeats = Number.MAX_SAFE_INTEGER
): TrusteeAccess {
  const savedToken = storage.getItem(tokenKey(id)) ?? "";
  const savedIndex = storage.getItem(seatKey(id)) ?? "1";
  const index = Number(savedIndex);
  const validSeat = /^[1-9][0-9]*$/u.test(savedIndex) && index <= maxSeats;
  const token = /^[A-Za-z0-9_-]{43}$/u.test(savedToken) ? savedToken : "";
  if (!validSeat) {
    clearTrusteeAccess(storage, id);
    return { token: "", index: "1" };
  }
  if (token === "" && savedToken !== "") storage.removeItem(tokenKey(id));
  return { token, index: savedIndex };
}

export function rememberTrusteeSeat(storage: SessionStore, id: string, index: string): void {
  if (!/^[1-9][0-9]*$/u.test(index)) throw new TypeError("Trustee seat must be a positive integer");
  storage.setItem(seatKey(id), index);
}

export function saveTrusteeAccess(
  storage: SessionStore,
  id: string,
  token: string,
  index: string
): void {
  if (!/^[A-Za-z0-9_-]{43}$/u.test(token)) throw new TypeError("Invalid trustee token");
  rememberTrusteeSeat(storage, id, index);
  storage.setItem(tokenKey(id), token);
}

export function clearTrusteeAccess(storage: SessionStore, id: string): void {
  storage.removeItem(tokenKey(id));
  storage.removeItem(seatKey(id));
}

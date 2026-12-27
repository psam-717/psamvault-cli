"use client";

import { useCallback, useEffect, useState } from "react";
import { type Account, get } from "./api";
import { useVault } from "./vault";

/** Read from the server each time a page needs it, because a terminal can change it. */
export function useAccount(): [Account | null, () => Promise<void>] {
  const { attempt } = useVault();
  const [account, setAccount] = useState<Account | null>(null);
  const load = useCallback(() => attempt(async () => setAccount(await get<Account>("/account"))), [attempt]);
  useEffect(() => { load(); }, [load]);
  return [account, load];
}

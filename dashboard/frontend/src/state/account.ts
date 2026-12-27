"use client";

import { useEffect } from "react";
import type { Account } from "./api";
import { useVault } from "./vault";

/** Read again when a page needs it, because a terminal can change it. The last answer shows at once. */
export function useAccount(): [Account | null, () => Promise<void>] {
  const { account, loadAccount, attempt } = useVault();
  useEffect(() => { void attempt(loadAccount); }, [attempt, loadAccount]);
  return [account, loadAccount];
}

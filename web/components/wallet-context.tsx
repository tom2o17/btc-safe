"use client";

import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { api, type AddressInfo, type Wallet } from "@/lib/api";

type Ctx = {
  wallet: Wallet | null;
  receive: AddressInfo | null;
  error: unknown;
  refresh: () => Promise<void>;
  sync: () => Promise<void>;
  setReceive: (a: AddressInfo) => void;
};

const WalletCtx = createContext<Ctx | null>(null);

export function useWallet(): Ctx & { wallet: Wallet } {
  const c = useContext(WalletCtx);
  if (!c || !c.wallet) throw new Error("useWallet outside a loaded WalletProvider");
  return c as Ctx & { wallet: Wallet };
}

export function useWalletMaybe(): Ctx | null {
  return useContext(WalletCtx);
}

export function WalletProvider({ id, children }: { id: string; children: ReactNode }) {
  const [wallet, setWallet] = useState<Wallet | null>(null);
  const [receive, setReceive] = useState<AddressInfo | null>(null);
  const [error, setError] = useState<unknown>(null);

  // last_synced_at the receive address was last checked against.
  const checkedAt = useRef<string | null | undefined>(undefined);

  const refresh = useCallback(async () => {
    let synced: string | null | undefined;
    try {
      const w = await api<Wallet>(`/wallets/${id}`);
      synced = w.last_synced_at;
      setWallet(w);
      setError(null);
    } catch (e) {
      setError(e);
    }
    // Receive address to hand out: the latest one if nothing has paid to it yet, else the server
    // allocates the next (never an address that already received funds). Re-checked whenever the
    // wallet has synced since the last check, so a payment that lands while the app is open moves
    // it on without every tab locking the wallet every 10 s. Never steps back to a lower index
    // (a slow check racing a just-allocated New address).
    if (synced !== undefined && synced === checkedAt.current) return;
    checkedAt.current = synced;
    api<AddressInfo>(`/wallets/${id}/addresses?kind=receive`).then(
      (a) =>
        setReceive((prev) =>
          prev && (a.index < prev.index || (prev.address === a.address && prev.used === a.used && prev.label === a.label)) ? prev : a,
        ),
      () => undefined,
    );
  }, [id]);

  const sync = useCallback(async () => {
    try {
      await api(`/wallets/${id}/sync`, { method: "POST" });
    } finally {
      await refresh();
    }
  }, [id, refresh]);

  useEffect(() => {
    void refresh();
    const t = setInterval(() => void refresh(), 10_000);
    return () => clearInterval(t);
  }, [id, refresh]);

  return <WalletCtx.Provider value={{ wallet, receive, error, refresh, sync, setReceive }}>{children}</WalletCtx.Provider>;
}

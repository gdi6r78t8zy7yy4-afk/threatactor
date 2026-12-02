import { create } from "zustand";

import { setSessionLostHandler, type Principal } from "../api/client";

interface SessionState {
  principal: Principal | null;
  setPrincipal: (p: Principal) => void;
  clear: () => void;
}

export const useSession = create<SessionState>((set) => ({
  principal: null,
  setPrincipal: (principal) => set({ principal }),
  clear: () => set({ principal: null }),
}));

// The API client reports unrecoverable session loss (revoked family) here.
setSessionLostHandler(() => useSession.getState().clear());

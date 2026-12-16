import { createContext, useContext } from "react";

/*
 * Shared by the shell and the pages: backend health (polled once in
 * AppShell) and the scan currently shown (set by ScanLayout), for the
 * top bar's name and score badge.
 */
export const ShellContext = createContext({
    health: null,
    currentScan: null,
    setCurrentScan: () => {},
});

export function useShell() {
    return useContext(ShellContext);
}

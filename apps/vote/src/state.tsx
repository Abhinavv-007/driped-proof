import { createContext, useContext, useMemo, useState } from "react";
import type { ReactNode } from "react";
import type { TokenKit } from "./model";

type Theme = "dark" | "light";

interface ThemeContextValue {
  theme: Theme;
  toggle(): void;
}

interface SessionContextValue {
  tokenKit: TokenKit | null;
  setTokenKit(value: TokenKit | null): void;
}

const ThemeContext = createContext<ThemeContextValue | null>(null);
const SessionContext = createContext<SessionContextValue | null>(null);

export function AppProviders({ children }: { children: ReactNode }) {
  const [theme, setTheme] = useState<Theme>(() => {
    try {
      const saved = localStorage.getItem("glass-theme");
      return saved === "light" ? "light" : "dark";
    } catch {
      return "dark";
    }
  });
  const [tokenKit, setTokenKit] = useState<TokenKit | null>(null);

  document.documentElement.dataset.theme = theme;

  const themeValue = useMemo<ThemeContextValue>(
    () => ({
      theme,
      toggle() {
        const next = theme === "dark" ? "light" : "dark";
        try {
          localStorage.setItem("glass-theme", next);
        } catch {
          setTheme(next);
          return;
        }
        setTheme(next);
      }
    }),
    [theme]
  );
  const sessionValue = useMemo(() => ({ tokenKit, setTokenKit }), [tokenKit]);

  return (
    <ThemeContext.Provider value={themeValue}>
      <SessionContext.Provider value={sessionValue}>{children}</SessionContext.Provider>
    </ThemeContext.Provider>
  );
}

export function useTheme(): ThemeContextValue {
  const value = useContext(ThemeContext);
  if (value === null) throw new Error("Theme provider is missing");
  return value;
}

export function useSession(): SessionContextValue {
  const value = useContext(SessionContext);
  if (value === null) throw new Error("Session provider is missing");
  return value;
}

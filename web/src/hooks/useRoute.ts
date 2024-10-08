import { useEffect, useState } from "react";

import { parseRoute, type Route } from "../lib/router";

export function useRoute(): Route {
  const [hash, setHash] = useState<string>(() => window.location.hash);

  useEffect(() => {
    const onChange = (): void => setHash(window.location.hash);
    window.addEventListener("hashchange", onChange);
    return () => window.removeEventListener("hashchange", onChange);
  }, []);

  return parseRoute(hash);
}

export function navigate(href: string): void {
  window.location.hash = href.startsWith("#") ? href.slice(1) : href;
}

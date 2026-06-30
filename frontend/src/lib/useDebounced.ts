import { useEffect, useState } from 'react';

/**
 * Debounce a rapidly-changing value (e.g. template editor text) so the live
 * server-preview query keys on a settled value instead of every keystroke.
 * The local render stays instant; only the network call is throttled.
 */
export function useDebounced<T>(value: T, delayMs = 350): T {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const id = setTimeout(() => setDebounced(value), delayMs);
    return () => clearTimeout(id);
  }, [value, delayMs]);
  return debounced;
}

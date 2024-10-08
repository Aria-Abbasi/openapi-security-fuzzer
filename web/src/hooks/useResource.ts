import { useEffect, useState } from "react";

import { ApiError } from "../api";

export interface Resource<T> {
  data: T | null;
  loading: boolean;
  error: string | null;
  reload: () => void;
}

interface ResourceState<T> {
  data: T | null;
  loading: boolean;
  error: string | null;
}

export function messageFor(error: unknown): string {
  if (error instanceof ApiError) {
    return `${error.code}: ${error.message}`;
  }
  if (error instanceof Error) {
    return error.message;
  }
  return "Unexpected error";
}

export function useResource<T>(loader: () => Promise<T>, deps: readonly unknown[]): Resource<T> {
  const [state, setState] = useState<ResourceState<T>>({ data: null, loading: true, error: null });
  const [nonce, setNonce] = useState(0);

  useEffect(() => {
    let active = true;
    setState((previous) => ({ ...previous, loading: true, error: null }));
    loader()
      .then((data) => {
        if (active) {
          setState({ data, loading: false, error: null });
        }
      })
      .catch((error: unknown) => {
        if (active) {
          setState({ data: null, loading: false, error: messageFor(error) });
        }
      });
    return () => {
      active = false;
    };
    // The caller owns the dependency list; the loader closes over route parameters.
  }, [...deps, nonce]);

  return {
    data: state.data,
    loading: state.loading,
    error: state.error,
    reload: () => setNonce((value) => value + 1),
  };
}

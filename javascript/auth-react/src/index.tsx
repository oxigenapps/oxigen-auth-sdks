import {
  createContext,
  createElement,
  Fragment,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react';
import { OxigenClient, type OxigenClientOptions, type User } from '@oxigen-ca/auth-js';

/** React bindings for @oxigen-ca/auth-js (SDK-004). */
type State = {
  client: OxigenClient;
  isLoading: boolean;
  isAuthenticated: boolean;
  user: User | undefined;
  error: Error | undefined;
  login: OxigenClient['loginWithRedirect'];
  logout: OxigenClient['logout'];
  getAccessToken: OxigenClient['getAccessToken'];
};
const Context = createContext<State | undefined>(undefined);

export function OxigenProvider({
  children,
  client: given,
  onRedirectCallback,
  ...options
}: Partial<OxigenClientOptions> & {
  children: ReactNode;
  client?: OxigenClient;
  /** Called after sign-in with the app state passed to `login`; default restores the URL. */
  onRedirectCallback?: (appState: unknown) => void;
}) {
  const client = useMemo(
    () => given ?? new OxigenClient(options as OxigenClientOptions),
    // The client is created once per provider.
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [given],
  );
  const [user, setUser] = useState<User | undefined>(client.getUser());
  const [isLoading, setLoading] = useState(true);
  const [error, setError] = useState<Error>();
  useEffect(() => client.onChange(setUser), [client]);
  useEffect(() => {
    const url = new URL(window.location.href);
    const returning =
      url.searchParams.has('state') &&
      (url.searchParams.has('code') || url.searchParams.has('error'));
    if (!returning) {
      setLoading(false);
      return;
    }
    client
      .handleRedirectCallback(url.href)
      .then(({ appState }) => {
        if (onRedirectCallback) onRedirectCallback(appState);
        else window.history.replaceState(null, '', url.pathname);
      })
      .catch((failure: Error) => setError(failure))
      .finally(() => setLoading(false));
    // Handle the callback once on mount.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [client]);
  const login = useCallback<OxigenClient['loginWithRedirect']>(
    (value) => client.loginWithRedirect(value),
    [client],
  );
  const logout = useCallback<OxigenClient['logout']>(
    (value) => client.logout(value),
    [client],
  );
  const getAccessToken = useCallback(() => client.getAccessToken(), [client]);
  const value = useMemo<State>(
    () => ({
      client,
      isLoading,
      isAuthenticated: !!user,
      user,
      error,
      login,
      logout,
      getAccessToken,
    }),
    [client, isLoading, user, error, login, logout, getAccessToken],
  );
  return createElement(Context.Provider, { value }, children);
}

export function useOxigen() {
  const state = useContext(Context);
  if (!state) throw new Error('useOxigen must be used inside <OxigenProvider>.');
  return state;
}

/** Renders children only for signed-in people; starts sign-in otherwise. */
export function RequireAuth({
  children,
  fallback = null,
}: {
  children: ReactNode;
  fallback?: ReactNode;
}) {
  const { isLoading, isAuthenticated, login } = useOxigen();
  useEffect(() => {
    if (!isLoading && !isAuthenticated)
      void login({ appState: window.location.pathname + window.location.search });
  }, [isLoading, isAuthenticated, login]);
  return createElement(Fragment, null, isAuthenticated ? children : fallback);
}

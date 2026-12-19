import {
  computed,
  inject,
  shallowRef,
  type App,
  type InjectionKey,
  type Plugin,
} from 'vue';
import type { NavigationGuard } from 'vue-router';
import {
  OxigenBrowserSession,
  OxigenClient,
  type OxigenClientOptions,
} from '@oxigen-ca/auth-js';

export type OxigenVueOptions = (OxigenClientOptions | { client: OxigenClient }) & {
  /** Use router.replace here for an application-specific callback destination. */
  onRedirectCallback?: (appState: unknown) => void | Promise<void>;
};

function bindings(session: OxigenBrowserSession) {
  const state = shallowRef(session.getState());
  const unsubscribe = session.subscribe((value) => (state.value = value));
  return {
    isLoading: computed(() => state.value.isLoading),
    isAuthenticated: computed(() => state.value.isAuthenticated),
    user: computed(() => state.value.user),
    error: computed(() => state.value.error),
    ready: () => session.initialize(),
    login: (options?: Parameters<OxigenClient['loginWithRedirect']>[0]) =>
      session.login(options),
    logout: (options?: Parameters<OxigenClient['logout']>[0]) => session.logout(options),
    getAccessToken: () => session.getAccessToken(),
    requireAuth: (returnTo: string) => session.requireAuth(returnTo),
    dispose() {
      unsubscribe();
      session.destroy();
    },
  };
}

export type OxigenVueAuth = Omit<ReturnType<typeof bindings>, 'dispose'>;
const key: InjectionKey<OxigenVueAuth> = Symbol('Oxigen Auth');

/** Create one plugin per app (and per SSR request); never share authenticated state across apps. */
export function createOxigenAuth(options: OxigenVueOptions) {
  let owner: App | undefined;
  let auth: ReturnType<typeof bindings> | undefined;
  let disposed = false;
  const get = () => {
    if (!auth || disposed)
      throw new Error('Install this Oxigen Auth plugin in a Vue app before using it.');
    return auth;
  };
  const plugin: Plugin & {
    install: (app: App) => void;
    ready: () => Promise<void>;
    guard: NavigationGuard;
  } = {
    install(app) {
      if (owner) throw new Error('Create a separate Oxigen Auth plugin for each app.');
      owner = app;
      const browser = typeof window !== 'undefined';
      // On the server no storage, client construction or provider request is allowed.
      // An inert session is unnecessary: expose a request-local anonymous state instead.
      if (!browser) {
        const anonymous = shallowRef(undefined);
        const unavailable = async (): Promise<never> => {
          throw new Error('Authentication actions are available only in the browser.');
        };
        app.provide(key, {
          isLoading: computed(() => false),
          isAuthenticated: computed(() => false),
          user: computed(() => anonymous.value),
          error: computed(() => undefined),
          ready: async () => {},
          login: unavailable,
          logout: unavailable,
          getAccessToken: unavailable,
          requireAuth: async () => false,
        });
        return;
      }
      const client = 'client' in options ? options.client : new OxigenClient(options);
      auth = bindings(
        new OxigenBrowserSession(client, {
          url: window.location.href,
          replaceUrl: (path) => window.history.replaceState(null, '', path),
          onRedirectCallback: options.onRedirectCallback,
        }),
      );
      app.provide(key, auth);
      void auth.ready();
      app.onUnmount(() => {
        disposed = true;
        auth?.dispose();
      });
    },
    ready: () =>
      owner && typeof window === 'undefined' ? Promise.resolve() : get().ready(),
    guard: (to) =>
      owner && typeof window === 'undefined' ? false : get().requireAuth(to.fullPath),
  };
  return plugin;
}

export function useOxigen(): OxigenVueAuth {
  const auth = inject(key);
  if (!auth) throw new Error('Install createOxigenAuth before calling useOxigen.');
  return auth;
}

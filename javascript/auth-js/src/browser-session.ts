import type { OxigenClient, User } from './index.js';

export type OxigenBrowserState = {
  isLoading: boolean;
  isAuthenticated: boolean;
  user: User | undefined;
  error: Error | undefined;
};

export type OxigenBrowserSessionOptions = {
  /** Current browser URL. Omit on the server: no callback or sign-in is started. */
  url?: string;
  /** Replace the callback URL after successful sign-in. */
  replaceUrl?: (path: string) => void | Promise<void>;
  /** Overrides default same-origin app-state restoration. */
  onRedirectCallback?: (appState: unknown) => void | Promise<void>;
};

/** Only local routes may be restored from application state after sign-in. */
export function oxigenReturnPath(value: unknown, fallback = '/'): string {
  if (
    typeof value !== 'string' ||
    !value.startsWith('/') ||
    value.startsWith('//') ||
    /[\\\u0000-\u0020\u007f]/.test(value)
  )
    return fallback === '/' ? '/' : oxigenReturnPath(fallback);
  return value;
}

/** Shared lifecycle for framework adapters; all protocol handling stays in OxigenClient. */
export class OxigenBrowserSession {
  private state: OxigenBrowserState;
  private readonly listeners = new Set<(state: OxigenBrowserState) => void>();
  private readonly unsubscribe: () => void;
  private initialization?: Promise<void>;
  private signingIn?: Promise<void>;
  private destroyed = false;

  constructor(
    readonly client: OxigenClient,
    private readonly options: OxigenBrowserSessionOptions = {},
  ) {
    const user = client.getUser();
    this.state = { isLoading: true, isAuthenticated: !!user, user, error: undefined };
    this.unsubscribe = client.onChange((user) =>
      this.update({ user, isAuthenticated: !!user }),
    );
  }

  getState(): Readonly<OxigenBrowserState> {
    return this.state;
  }

  subscribe(listener: (state: Readonly<OxigenBrowserState>) => void) {
    this.assertActive();
    this.listeners.add(listener);
    listener(this.state);
    return () => void this.listeners.delete(listener);
  }

  /** Idempotent: concurrent bootstrap and router guards consume the callback once. */
  initialize(): Promise<void> {
    this.assertActive();
    return (this.initialization ??= this.start());
  }

  private async start() {
    try {
      if (!this.options.url) return;
      const url = new URL(this.options.url);
      const returning =
        url.searchParams.has('state') &&
        (url.searchParams.has('code') || url.searchParams.has('error'));
      if (!returning) return;
      const { appState } = await this.client.handleRedirectCallback(url.href);
      if (this.destroyed) return;
      if (this.options.onRedirectCallback)
        await this.options.onRedirectCallback(appState);
      else await this.options.replaceUrl?.(oxigenReturnPath(appState, url.pathname));
    } catch (failure) {
      this.update({ error: this.errorOf(failure) });
    } finally {
      this.update({ isLoading: false });
    }
  }

  login(options?: Parameters<OxigenClient['loginWithRedirect']>[0]): Promise<void> {
    this.assertActive();
    if (!this.options.url)
      return Promise.reject(new Error('Sign-in is available only in the browser.'));
    if (this.signingIn) return this.signingIn;
    this.update({ error: undefined });
    const signingIn = this.client.loginWithRedirect(options).catch((failure) => {
      this.update({ error: this.errorOf(failure) });
      if (this.signingIn === signingIn) this.signingIn = undefined;
      throw failure;
    });
    // Keep successful navigation single-flight until the browser leaves or signs out.
    this.signingIn = signingIn;
    return signingIn;
  }

  async logout(options?: Parameters<OxigenClient['logout']>[0]) {
    this.assertActive();
    this.signingIn = undefined;
    this.update({ error: undefined });
    try {
      await this.client.logout(options);
    } catch (failure) {
      this.update({ error: this.errorOf(failure) });
      throw failure;
    }
  }

  async getAccessToken() {
    this.assertActive();
    try {
      return await this.client.getAccessToken();
    } catch (failure) {
      this.update({ error: this.errorOf(failure) });
      throw failure;
    }
  }

  /** UI routing only: the destination API must independently validate tokens and permissions. */
  async requireAuth(returnTo: string): Promise<boolean> {
    await this.initialize();
    if (this.destroyed || !this.options.url || this.state.error) return false;
    if (this.client.isAuthenticated()) {
      try {
        await this.getAccessToken();
        return !this.destroyed;
      } catch {
        return false;
      }
    }
    try {
      await this.login({ appState: oxigenReturnPath(returnTo) });
    } catch {
      // The error is available in state; never grant navigation after failed sign-in.
    }
    return false;
  }

  destroy() {
    if (this.destroyed) return;
    this.destroyed = true;
    this.unsubscribe();
    this.listeners.clear();
  }

  private update(patch: Partial<OxigenBrowserState>) {
    if (this.destroyed) return;
    this.state = { ...this.state, ...patch };
    for (const listener of this.listeners) listener(this.state);
  }

  private assertActive() {
    if (this.destroyed) throw new Error('This authentication session was disposed.');
  }

  private errorOf(failure: unknown) {
    return failure instanceof Error ? failure : new Error('Authentication failed.');
  }
}

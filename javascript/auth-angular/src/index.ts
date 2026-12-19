import { DOCUMENT, isPlatformBrowser } from '@angular/common';
import {
  DestroyRef,
  InjectionToken,
  PLATFORM_ID,
  computed,
  inject,
  makeEnvironmentProviders,
  provideAppInitializer,
  signal,
  type EnvironmentProviders,
} from '@angular/core';
import type { CanActivateFn, CanMatchFn } from '@angular/router';
import {
  OxigenBrowserSession,
  OxigenClient,
  type OxigenBrowserState,
  type OxigenClientOptions,
} from '@oxigen-ca/auth-js';

export type OxigenAngularOptions = (OxigenClientOptions | { client: OxigenClient }) & {
  /** Restore with your Angular Router, or omit to replace browser history. */
  onRedirectCallback?: (appState: unknown) => void | Promise<void>;
};

const OPTIONS = new InjectionToken<OxigenAngularOptions>('Oxigen Auth options');

/** Request-scoped DI service. No client, storage or redirect is created during SSR. */
export class OxigenAuthService {
  private readonly state = signal<OxigenBrowserState>({
    isLoading: false,
    isAuthenticated: false,
    user: undefined,
    error: undefined,
  });
  private readonly session: OxigenBrowserSession | undefined;
  readonly isLoading = computed(() => this.state().isLoading);
  readonly isAuthenticated = computed(() => this.state().isAuthenticated);
  readonly user = computed(() => this.state().user);
  readonly error = computed(() => this.state().error);

  constructor() {
    const options = inject(OPTIONS);
    const document = inject(DOCUMENT);
    const browser = isPlatformBrowser(inject(PLATFORM_ID));
    const destroyRef = inject(DestroyRef);
    if (!browser) return;
    const client = 'client' in options ? options.client : new OxigenClient(options);
    const session = new OxigenBrowserSession(client, {
      url: document.location.href,
      replaceUrl: (path) => document.defaultView?.history.replaceState(null, '', path),
      onRedirectCallback: options.onRedirectCallback,
    });
    this.session = session;
    const unsubscribe = session.subscribe((state) => this.state.set({ ...state }));
    destroyRef.onDestroy(() => {
      unsubscribe();
      session.destroy();
    });
  }

  initialize() {
    return this.session?.initialize() ?? Promise.resolve();
  }

  login(options?: Parameters<OxigenClient['loginWithRedirect']>[0]) {
    return this.browserSession().login(options);
  }

  logout(options?: Parameters<OxigenClient['logout']>[0]) {
    return this.browserSession().logout(options);
  }

  getAccessToken() {
    return this.browserSession().getAccessToken();
  }

  requireAuth(returnTo: string) {
    return this.session?.requireAuth(returnTo) ?? Promise.resolve(false);
  }

  private browserSession() {
    if (!this.session)
      throw new Error('Authentication actions are available only in the browser.');
    return this.session;
  }
}

/** Add once to bootstrapApplication/app.config.ts. Callback completion precedes initial routing. */
export function provideOxigenAuth(options: OxigenAngularOptions): EnvironmentProviders {
  return makeEnvironmentProviders([
    { provide: OPTIONS, useValue: options },
    { provide: OxigenAuthService, useFactory: () => new OxigenAuthService() },
    provideAppInitializer(() => inject(OxigenAuthService).initialize()),
  ]);
}

/** Per-route canActivate guard; returns false while redirecting or after an authentication error. */
export const oxigenAuthGuard: CanActivateFn = (_route, state) =>
  inject(OxigenAuthService).requireAuth(state.url);

/** Optional lazy-route guard. Do not attach either guard to your callback or error page. */
export const oxigenAuthMatchGuard: CanMatchFn = (_route, segments) =>
  inject(OxigenAuthService).requireAuth(
    `/${segments.map((part) => part.path).join('/')}`,
  );

/**
 * The few Cloudflare Workers globals the Worker code names, for typechecking the tests (tsconfig.tests.json). The tests run
 * on Node with the DOM lib, which conflicts with @cloudflare/workers-types, so only what the Worker sources use is declared.
 */
interface Fetcher { fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> }
interface KVNamespace {
  get(key: string): Promise<string | null>;
  put(key: string, value: string, options?: { expirationTtl?: number }): Promise<void>;
  delete(key: string): Promise<void>;
}
interface ExecutionContext { waitUntil(promise: Promise<unknown>): void; passThroughOnException(): void }
interface ExportedHandler<Env = unknown> { fetch?(request: Request, env: Env, ctx: ExecutionContext): Response | Promise<Response> }

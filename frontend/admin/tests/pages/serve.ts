/** Serves the pages that were built, as they are shipped, for as long as the tests run. */
import { fileURLToPath } from "node:url";
import { preview } from "vite";

interface Tests {
  provide: (name: string, value: string) => void;
}

export default async function serve(tests: Tests): Promise<() => Promise<void>> {
  const root = fileURLToPath(new URL("../../", import.meta.url));
  const server = await preview({ root, configFile: false, preview: { host: "127.0.0.1" } });
  const [origin] = server.resolvedUrls?.local ?? [];
  if (!origin) throw new Error("the pages are not served");
  tests.provide("origin", origin);
  return () => server.close();
}

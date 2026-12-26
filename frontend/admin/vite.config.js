import { brotliCompressSync, constants, gzipSync } from "node:zlib";
import { svelte } from "@sveltejs/vite-plugin-svelte";
import { defineConfig } from "vite";

/** Puts beside each file what a browser is sent: its bytes in brotli and in gzip. */
const compressed = {
  name: "compressed",
  apply: "build",
  enforce: "post",
  generateBundle(_, bundle) {
    for (const [fileName, file] of Object.entries(bundle)) {
      if (!fileName.startsWith("assets/")) continue;
      const bytes = Buffer.from(file.type === "chunk" ? file.code : file.source);
      const params = {
        [constants.BROTLI_PARAM_QUALITY]: constants.BROTLI_MAX_QUALITY,
        [constants.BROTLI_PARAM_SIZE_HINT]: bytes.length,
      };
      const emit = (ending, source) =>
        this.emitFile({ type: "asset", fileName: `${fileName}.${ending}`, source });
      emit("br", brotliCompressSync(bytes, { params }));
      emit("gz", gzipSync(bytes, { level: constants.Z_BEST_COMPRESSION }));
    }
  },
};

export default defineConfig({
  plugins: [svelte(), compressed],
  // What `crates/http/src/pages.rs` puts the nonce of each answer in place of.
  html: { cspNonce: "TABELLARIUS-CSP-NONCE" },
  build: {
    // The oldest browsers of NFR-28 that keep the cookie of the view.
    target: ["chrome138", "firefox140", "safari26"],
    // A picture in a `data:` address is refused by the policy of the shell.
    assetsInlineLimit: 0,
    modulePreload: false,
    // The notices of the packages whose code is in the scripts. A copy goes with
    // the binary, and the pr tier compares the two.
    license: { fileName: "licenses.md" },
  },
});

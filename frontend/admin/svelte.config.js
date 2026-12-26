export default {
  compilerOptions: {
    runes: true,
    // By default it is that of the path of a component outside of this directory:
    // the pages would not be the same when they are built elsewhere.
    cssHash: ({ hash, css }) => `svelte-${hash(css)}`,
  },
};

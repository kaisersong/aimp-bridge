declare module "*.wasm" {
  const core: WebAssembly.Module;
  export default core;
}

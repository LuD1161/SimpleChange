import { handle } from "./lib.js";

export default { fetch: (request, env) => handle(request, env) };

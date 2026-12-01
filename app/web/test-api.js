// Included only by `vite build --mode test`, never in the normal demo build.
import * as history from "./history.js";
import * as pins from "./pins.js";
import * as identity from "./identity.js";
import * as custody from "./custody.js";
window.testApi = { ...history, ...pins, ...identity, ...custody };

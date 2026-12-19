import { render } from "@solidjs/web";
import "./styles.css";
import "./lib/theme";
import { App } from "./App";

const root = document.getElementById("app");
if (!root) throw new Error("missing #app");
render(() => <App />, root);

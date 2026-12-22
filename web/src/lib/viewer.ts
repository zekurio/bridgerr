// Who is looking, for the small parts that appear on everybody's pages.
import { createSignal } from "solid-js";

const [viewerIsAdmin, setViewerIsAdmin] = createSignal(false);
export { setViewerIsAdmin, viewerIsAdmin };

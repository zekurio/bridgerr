// This one is broken on purpose: the bracket after ctx is missing.
// Fix it while `bridgerr dev` runs and watch the service come back.
import { defineAdapter } from "bridgerr";

export default defineAdapter({
  options(user) {
    return { player: user.username };
  },

  register(ctx {
    return { externalId: ctx.options.player };
  },

  suspend() {},

  resume() {},
});

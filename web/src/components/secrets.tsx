// One-time secret reveal. Secret values live only in this component's signal while
// the dialog is open, and are dropped when it finishes closing. They never go to
// the URL, storage, the console or a toast. The server keeps them in memory until
// the person says they are saved, so a lost answer or a closed tab loses nothing.
import type { JSX } from "@solidjs/web";
import { Button } from "@ui-sdk/solid/button";
import {
  Dialog,
  DialogBackdrop,
  DialogContent,
  DialogDescription,
  DialogTitle,
} from "@ui-sdk/solid/dialog";
import {
  PasswordInput,
  PasswordInputControl,
  PasswordInputToggle,
} from "@ui-sdk/solid/password-input";
import { createSignal, For, onSettled, Show } from "solid-js";
import { api } from "../api/client";
import type { Secret } from "../api/types";
import { rescueFocus } from "../lib/focus";
import { IconCheck, IconCopy, IconEye, IconEyeOff } from "./icons";

export interface SecretGroup {
  /** What to confirm when they are saved. */
  id: string | null;
  serviceName: string;
  secrets: Secret[];
}

/** Ids of what the dialog has shown. The server hands them out until they are confirmed. */
const seen = new Set<string>();

let push: ((groups: SecretGroup[]) => void) | null = null;

/** Show secrets in the reveal dialog. Groups queue up while it is already open. */
export function revealSecrets(groups: SecretGroup[]): void {
  const nonEmpty = groups.filter((g) => g.secrets.length > 0);
  if (nonEmpty.length) push?.(nonEmpty);
}

/**
 * Fetch and show what the server still holds: from before, or from an answer that got lost.
 * Returns the ids of the services with something the dialog hasn't shown before.
 */
export async function collectSecrets(): Promise<string[]> {
  try {
    const { items } = await api.pendingSecrets();
    const fresh = items.filter((i) => i.secrets_id === null || !seen.has(i.secrets_id));
    revealSecrets(
      items.map((i) => ({ id: i.secrets_id, serviceName: i.service_name, secrets: i.secrets })),
    );
    return fresh.map((i) => i.service_id);
  } catch {
    return []; // nothing to show now, they wait on the server
  }
}

async function copyText(text: string, host: HTMLElement): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
    return;
  } catch {
    // Not there over plain HTTP, or refused by the browser. The old way may still work.
  }
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.setAttribute("readonly", "");
  ta.setAttribute("aria-hidden", "true");
  ta.style.position = "fixed";
  ta.style.opacity = "0";
  ta.style.pointerEvents = "none";
  host.appendChild(ta);
  ta.select();
  let ok = false;
  try {
    ok = document.execCommand("copy");
  } finally {
    ta.value = "";
    ta.remove();
  }
  if (!ok) throw new Error("The browser doesn't let bridgerr copy. Select the value and copy it.");
}

function SecretRow(props: { secret: Secret; onCopied: (label: string) => void }) {
  const [copied, setCopied] = createSignal(false);
  const [copyError, setCopyError] = createSignal("");
  let row: HTMLDivElement | undefined;
  let timer: ReturnType<typeof setTimeout> | undefined;
  onSettled(() => () => clearTimeout(timer));

  const copy = async (e: MouseEvent) => {
    const button = e.currentTarget as HTMLButtonElement;
    setCopyError("");
    try {
      await copyText(props.secret.value, row ?? document.body);
      button.focus();
      setCopied(true);
      props.onCopied(props.secret.label);
      clearTimeout(timer);
      timer = setTimeout(() => setCopied(false), 2000);
    } catch (err) {
      button.focus();
      setCopyError(err instanceof Error ? err.message : "Copy failed.");
    }
  };

  // An input drops line breaks, and a settings file without them is broken.
  const multiline = () => props.secret.value.includes("\n");

  const CopyButton = () => (
    <Button class="btn w-[6.5rem] flex-none" onClick={copy}>
      {copied() ? <IconCheck /> : <IconCopy />}
      {copied() ? "Copied" : "Copy"}
      <span class="sr-only"> {props.secret.label}</span>
    </Button>
  );

  return (
    <div ref={(el) => (row = el)} class="grid gap-1.5">
      <span class="font-[650]">{props.secret.label}</span>
      <Show
        when={multiline()}
        fallback={
          <div class="flex items-stretch gap-2">
            <PasswordInput
              readOnly
              value={props.secret.value}
              autoComplete="off"
              class="relative min-w-0 flex-1"
            >
              <PasswordInputControl
                class="field-input mono pe-10"
                aria-label={props.secret.label}
                spellcheck={false}
              />
              <PasswordInputToggle
                class="btn absolute inset-y-0 end-0 my-auto me-0.5"
                data-variant="ghost"
                data-size="icon"
                aria-label={`Show ${props.secret.label}`}
              >
                {(state) => (state.visible ? <IconEyeOff /> : <IconEye />)}
              </PasswordInputToggle>
            </PasswordInput>
            <CopyButton />
          </div>
        }
      >
        <textarea
          class="field-input mono"
          readonly
          wrap="off"
          rows={Math.min(12, props.secret.value.trimEnd().split("\n").length + 1)}
          aria-label={props.secret.label}
          spellcheck={false}
          value={props.secret.value}
        />
        <div class="flex justify-end">
          <CopyButton />
        </div>
      </Show>
      <Show when={props.secret.description}>
        {(d) => <p class="field-desc m-0">{d()}</p>}
      </Show>
      <Show when={copyError()}>
        <p class="field-error m-0" role="alert">
          {copyError()}
        </p>
      </Show>
    </div>
  );
}

export function SecretsHost(): JSX.Element {
  const [open, setOpen] = createSignal(false);
  const [groups, setGroups] = createSignal<SecretGroup[]>([]);
  const [announce, setAnnounce] = createSignal("");
  const saved = new Set<string>();
  // If this gets lost, it is repeated when the server hands them out again.
  const confirm = (ids: string[]) => {
    if (ids.length > 0) api.confirmSecrets(ids).catch(() => {});
  };

  onSettled(() => {
    push = (next) => {
      // The server hands out the same ones again until they are confirmed.
      const fresh = next.filter((g) => g.id === null || !seen.has(g.id));
      confirm(next.flatMap((g) => (g.id !== null && saved.has(g.id) ? g.id : [])));
      if (fresh.length === 0) return;
      for (const g of fresh) if (g.id !== null) seen.add(g.id);
      setGroups((g) => [...g, ...fresh]);
      setOpen(true);
    };
    return () => {
      push = null;
    };
  });

  const close = () => {
    const ids = groups().flatMap((g) => g.id ?? []);
    for (const id of ids) saved.add(id);
    setOpen(false);
    confirm(ids);
  };

  const count = () => groups().reduce((n, g) => n + g.secrets.length, 0);
  const only = () => (count() === 1 ? groups().flatMap((g) => g.secrets)[0] : undefined);

  return (
    <Dialog
      open={open()}
      dismissible={false}
      onOpenChange={(next) => setOpen(next)}
      onOpenChangeComplete={(isOpen) => {
        if (!isOpen) {
          setGroups([]);
          setAnnounce("");
          rescueFocus();
        }
      }}
    >
      <DialogBackdrop class="dialog-backdrop" />
      <DialogContent class="dialog" initialFocus="content">
        <DialogTitle class="dialog-title">
          {only() ? "Save this before you close it" : "Save these before you close them"}
        </DialogTitle>
        <DialogDescription class="dialog-desc">
          bridgerr forgets {only() ? "it" : "them"} once you close this. A password manager is a
          good place.
        </DialogDescription>

        <For each={groups()}>
          {(group) => (
            <section class="mt-6 grid gap-4">
              <h3>{group.serviceName}</h3>
              <For each={group.secrets}>
                {(secret) => (
                  <SecretRow
                    secret={secret}
                    onCopied={(label) => setAnnounce(`${label} copied`)}
                  />
                )}
              </For>
            </section>
          )}
        </For>

        <p class="sr-only" aria-live="polite">
          {announce()}
        </p>

        <div class="dialog-actions mt-5">
          <button type="button" class="btn" data-variant="primary" onClick={close}>
            I saved {only() ? "it" : "them"}
          </button>
        </div>
      </DialogContent>
    </Dialog>
  );
}

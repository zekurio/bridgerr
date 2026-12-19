// One-time secret reveal. Secret values live only in this component's signal while
// the dialog is open, and are dropped when it finishes closing. They never go to
// the URL, storage, the console or a toast.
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
import type { Secret } from "../api/types";
import { IconCheck, IconCopy, IconEye, IconEyeOff, IconKey } from "./icons";

export interface SecretGroup {
  serviceName: string;
  secrets: Secret[];
}

let push: ((groups: SecretGroup[]) => void) | null = null;

/** Show secrets in the reveal dialog. Groups queue up while it is already open. */
export function revealSecrets(groups: SecretGroup[]): void {
  const nonEmpty = groups.filter((g) => g.secrets.length > 0);
  if (nonEmpty.length) push?.(nonEmpty);
}

async function copyText(text: string, host: HTMLElement): Promise<void> {
  if (navigator.clipboard && window.isSecureContext) {
    await navigator.clipboard.writeText(text);
    return;
  }
  // Plain-HTTP deployments on a private network have no async clipboard API.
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
  if (!ok) throw new Error("Copy isn't available in this browser. Select the value and copy it.");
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

  return (
    <div ref={(el) => (row = el)} class="grid gap-1.5">
      <div class="flex flex-wrap items-baseline justify-between gap-x-3">
        <span class="font-semibold">{props.secret.label}</span>
      </div>
      <Show when={props.secret.description}>
        {(d) => <p class="m-0 -mt-1 text-[0.8125rem] text-ink-2">{d()}</p>}
      </Show>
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
        <Button class="btn w-[6.5rem] flex-none" onClick={copy}>
          {copied() ? <IconCheck /> : <IconCopy />}
          {copied() ? "Copied" : "Copy"}
        </Button>
      </div>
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

  onSettled(() => {
    push = (next) => {
      setGroups((g) => [...g, ...next]);
      setOpen(true);
    };
    return () => {
      push = null;
    };
  });

  const count = () => groups().reduce((n, g) => n + g.secrets.length, 0);

  return (
    <Dialog
      open={open()}
      dismissible={false}
      onOpenChange={(next) => setOpen(next)}
      onOpenChangeComplete={(isOpen) => {
        if (!isOpen) {
          setGroups([]);
          setAnnounce("");
        }
      }}
    >
      <DialogBackdrop class="dialog-backdrop" />
      <DialogContent class="dialog" data-size="wide" initialFocus="content">
        <div class="flex items-start gap-3">
          <span class="grid size-9 flex-none place-items-center rounded-lg bg-warn-soft text-warn-ink">
            <IconKey class="size-5" />
          </span>
          <div class="min-w-0">
            <DialogTitle class="dialog-title">
              {count() === 1 ? "Save this credential now" : "Save these credentials now"}
            </DialogTitle>
            <DialogDescription class="dialog-desc">
              Copy {count() === 1 ? "it" : "them"} into your password manager before you close
              this window.
            </DialogDescription>
          </div>
        </div>

        <div class="callout mt-4 flex gap-2.5" data-tone="warn" role="note">
          <strong class="font-semibold text-warn-ink">Shown once.</strong>
          <span>
            bridgerr doesn't store these values. After you close this window there is no way to
            see them again; you would have to generate new ones.
          </span>
        </div>

        <div class="mt-5 grid gap-6">
          <For each={groups()}>
            {(group) => (
              <section class="grid gap-4">
                <h3 class="m-0 border-b border-line pb-1.5 text-[0.8125rem] font-semibold text-ink-2">
                  {group.serviceName}
                </h3>
                <For each={group.secrets}>
                  {(secret) => (
                    <SecretRow
                      secret={secret}
                      onCopied={(label) => setAnnounce(`${label} copied to the clipboard`)}
                    />
                  )}
                </For>
              </section>
            )}
          </For>
        </div>

        <p class="sr-only" aria-live="polite">
          {announce()}
        </p>

        <div class="mt-6 flex justify-end border-t border-line pt-4">
          <button type="button" class="btn" data-variant="primary" onClick={() => setOpen(false)}>
            I've saved {count() === 1 ? "it" : "these"}
          </button>
        </div>
      </DialogContent>
    </Dialog>
  );
}

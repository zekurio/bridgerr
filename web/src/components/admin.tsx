// Shared admin pieces: link operations, the link controls menu, details and adopt dialogs.
import type { JSX } from "@solidjs/web";
import {
  createDialogController,
  Dialog,
  DialogBackdrop,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogTitle,
} from "@ui-sdk/solid/dialog";
import { Field, FieldDescription, FieldError, FieldLabel } from "@ui-sdk/solid/field";
import { Input } from "@ui-sdk/solid/input";
import { Menu, MenuContent, MenuItem, MenuSeparator, MenuTrigger } from "@ui-sdk/solid/menu";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectItemIndicator,
  SelectTrigger,
  SelectValue,
} from "@ui-sdk/solid/select";
import { Textarea } from "@ui-sdk/solid/textarea";
import { createSignal, For, Show } from "solid-js";
import { api, ApiError } from "../api/client";
import type { AdminLink, AdminLinkOp, AdminService, AdminUser } from "../api/types";
import { displayValue } from "../lib/format";
import { absoluteTime } from "../lib/time";
import { ask } from "./confirm";
import { IconAlert, IconCheck, IconChevronDown, IconMore } from "./icons";
import { notify } from "./toasts";
import { Mono, RelTime, StatusBadge } from "./ui";

export const linkKey = (l: { user_sub: string; service_id: string }) =>
  `${l.user_sub}\u0000${l.service_id}`;

const OP_TEXT: Record<AdminLinkOp, { done: string; failed: string }> = {
  retry: { done: "Reconciled", failed: "Retry failed" },
  resolve: { done: "Marked resolved", failed: "Couldn't mark resolved" },
  suspend: { done: "Suspended", failed: "Couldn't suspend" },
  resume: { done: "Resumed", failed: "Couldn't resume" },
  delete: { done: "Account deleted", failed: "Couldn't delete the account" },
  unlink: { done: "Unlinked", failed: "Couldn't unlink" },
};

/** Ask where needed, run a link operation and report it. */
export async function runLinkOp(
  link: AdminLink,
  op: AdminLinkOp,
  onChanged: (key: string, link: AdminLink | null) => void,
): Promise<void> {
  const who = `${link.username} on ${link.service_name}`;
  if (op === "resolve") {
    const ok = await ask({
      title: `Mark ${who} as resolved?`,
      description:
        "bridgerr records the wanted settings as applied and clears the error. No adapter hook runs.",
      note: `This does not touch ${link.service_name}. Only do this after you fixed the account there by hand.`,
      confirmLabel: "Mark resolved",
    });
    if (!ok) return;
  } else if (op === "delete") {
    const ok = await ask({
      title: `Delete ${link.username}'s ${link.service_name} account?`,
      description: `The adapter deletes account ${link.external_id || "(unknown)"} in ${link.service_name}, then bridgerr forgets the link. Data the user kept there is lost.`,
      confirmLabel: "Delete account",
      danger: true,
    });
    if (!ok) return;
  } else if (op === "unlink") {
    const ok = await ask({
      title: `Unlink ${who}?`,
      description:
        "bridgerr forgets this link. The account stays in the app, unmanaged: bridgerr will no longer update, suspend or delete it.",
      note: `Nothing is changed in ${link.service_name}.`,
      confirmLabel: "Unlink",
      danger: true,
    });
    if (!ok) return;
  } else if (op === "suspend") {
    const ok = await ask({
      title: `Suspend ${who}?`,
      description:
        "The adapter suspends the account and bridgerr holds it suspended until an administrator resumes it, even if the user keeps access.",
      confirmLabel: "Suspend",
    });
    if (!ok) return;
  }
  try {
    const r = await api.admin.linkOp(link.user_sub, link.service_id, op);
    onChanged(linkKey(link), r.link);
    notify.success(r.message ?? `${OP_TEXT[op].done}: ${who}`);
  } catch (err) {
    if (err instanceof ApiError && err.body && "link" in err.body && err.body.link !== undefined)
      onChanged(linkKey(link), err.body.link);
    if (err instanceof ApiError && err.status === 401) return;
    notify.error(err, `${OP_TEXT[op].failed}: ${who}`);
  }
}

export function LinkMenu(props: {
  link: AdminLink;
  busy: boolean;
  onOp: (op: AdminLinkOp) => void;
  onDetails: () => void;
}) {
  const l = () => props.link;
  return (
    <Menu
      onAction={(value) => {
        if (value === "details") props.onDetails();
        else props.onOp(value as AdminLinkOp);
      }}
    >
      <MenuTrigger
        class="btn"
        data-variant="ghost"
        data-size="icon"
        disabled={props.busy}
        aria-label={`Controls for ${l().username} on ${l().service_name}`}
      >
        <Show when={props.busy} fallback={<IconMore />}>
          <span class="spinner" aria-hidden="true" />
        </Show>
      </MenuTrigger>
      <MenuContent class="popup" side="bottom" align="end" sideOffset={4}>
        <MenuItem value="details" class="popup-item">
          Details…
        </MenuItem>
        <MenuSeparator class="popup-sep" />
        <MenuItem value="retry" class="popup-item">
          {l().status === "out_of_sync" || l().status === "error" ? "Retry" : "Resync"}
        </MenuItem>
        <Show when={l().status === "out_of_sync" || l().status === "error"}>
          <MenuItem value="resolve" class="popup-item">
            Mark resolved…
          </MenuItem>
        </Show>
        <Show
          when={l().status === "suspended"}
          fallback={
            <MenuItem value="suspend" class="popup-item">
              Suspend…
            </MenuItem>
          }
        >
          <MenuItem value="resume" class="popup-item">
            Resume
          </MenuItem>
        </Show>
        <MenuSeparator class="popup-sep" />
        <MenuItem value="delete" class="popup-item" destructive>
          Delete account in app…
        </MenuItem>
        <MenuItem value="unlink" class="popup-item" destructive>
          Unlink, keep the account…
        </MenuItem>
      </MenuContent>
    </Menu>
  );
}

// ---- Diff ------------------------------------------------------------------

export function JsonValue(props: { value: unknown; class?: string }) {
  return (
    <pre
      class={[
        "mono m-0 max-h-48 overflow-auto rounded-md whitespace-pre-wrap break-all",
        props.class,
      ]}
    >
      {displayValue(props.value)}
    </pre>
  );
}

export function OptionsDiff(props: { diff: AdminLink["options_diff"] }) {
  return (
    <Show
      when={props.diff.length > 0}
      fallback={<p class="m-0 text-[0.8125rem] text-ink-3">No option changes.</p>}
    >
      <div class="overflow-x-auto rounded-md border border-line">
        <table class="w-full min-w-[30rem] border-collapse text-[0.8125rem]">
          <caption class="sr-only">Options: applied value and the value the identity provider wants</caption>
          <thead>
            <tr class="bg-surface-2 text-start text-ink-2">
              <th scope="col" class="w-[22%] px-3 py-1.5 text-start font-semibold">
                Option
              </th>
              <th scope="col" class="px-3 py-1.5 text-start font-semibold">
                Applied <span class="font-normal text-ink-3">(old)</span>
              </th>
              <th scope="col" class="px-3 py-1.5 text-start font-semibold">
                Wanted <span class="font-normal text-ink-3">(new)</span>
              </th>
            </tr>
          </thead>
          <tbody>
            <For each={props.diff} keyed={(x) => x.key}>
              {(row) => (
                <tr class="border-t border-line align-top">
                  <th scope="row" class="px-3 py-2 text-start font-medium">
                    <Mono>{row().key}</Mono>
                  </th>
                  <td class="px-3 py-2">
                    <span class="sr-only">Old: </span>
                    <JsonValue
                      value={row().old}
                      class="bg-[var(--st-error-soft)] px-1.5 py-0.5 text-ink"
                    />
                  </td>
                  <td class="px-3 py-2">
                    <span class="sr-only">New: </span>
                    <JsonValue value={row().new} class="bg-[var(--st-active-soft)] px-1.5 py-0.5 text-ink" />
                  </td>
                </tr>
              )}
            </For>
          </tbody>
        </table>
      </div>
    </Show>
  );
}

// ---- Details dialog --------------------------------------------------------

export const detailsDialog = createDialogController<AdminLink>();

function Block(props: { title: string; children: JSX.Element }) {
  return (
    <section class="grid content-start gap-1.5">
      <h3 class="m-0 text-[0.8125rem] font-semibold text-ink-2">{props.title}</h3>
      {props.children}
    </section>
  );
}

export function LinkDetailsDialog() {
  return (
    <Dialog controller={detailsDialog}>
      <DialogBackdrop class="dialog-backdrop" />
      <DialogContent<AdminLink> class="dialog" data-size="wide">
        {(state) => (
          <Show when={state.payload}>
            {(l) => (
              <>
                <div class="flex flex-wrap items-center gap-2 pe-8">
                  <DialogTitle class="dialog-title">
                    {l().username} on {l().service_name}
                  </DialogTitle>
                  <StatusBadge status={l().status} held={l().held} />
                </div>
                <DialogDescription class="dialog-desc">
                  Everything bridgerr stores about this link. Read-only.
                </DialogDescription>
                <DialogClose class="btn absolute end-3 top-3" data-variant="ghost" data-size="sm">
                  Close
                </DialogClose>
                <div class="mt-4 grid gap-5">
                  <dl class="kv text-[0.8125rem]">
                    <dt>Account</dt>
                    <dd>
                      <Mono>{l().external_id || "none"}</Mono>
                    </dd>
                    <dt>User</dt>
                    <dd>
                      {l().username} ({l().email}){l().user_active ? "" : ", deactivated"}
                    </dd>
                    <dt>Access now</dt>
                    <dd>{l().has_access ? "Yes" : "No"}</dd>
                    <dt>Held</dt>
                    <dd>{l().held ? "Yes, suspended by an administrator" : "No"}</dd>
                    <dt>Last synced</dt>
                    <dd>
                      <RelTime iso={l().last_synced_at} />
                    </dd>
                    <dt>Created</dt>
                    <dd title={absoluteTime(l().created_at)}>{absoluteTime(l().created_at)}</dd>
                    <dt>Updated</dt>
                    <dd>{absoluteTime(l().updated_at)}</dd>
                  </dl>
                  <Show when={l().last_error}>
                    <Block title="Last error">
                      <pre class="mono callout m-0 overflow-auto whitespace-pre-wrap" data-tone="danger">
                        {l().last_error}
                      </pre>
                    </Block>
                  </Show>
                  <Show when={l().options_diff.length > 0}>
                    <Block title="Options that differ">
                      <OptionsDiff diff={l().options_diff} />
                    </Block>
                  </Show>
                  <Block title="Info shown to the user">
                    <Show
                      when={l().info.length > 0}
                      fallback={<p class="m-0 text-ink-3">None.</p>}
                    >
                      <dl class="kv text-[0.8125rem]">
                        <For each={l().info}>
                          {(i) => (
                            <>
                              <dt>{i.label}</dt>
                              <dd>{i.value}</dd>
                            </>
                          )}
                        </For>
                      </dl>
                    </Show>
                  </Block>
                  <div class="grid gap-5 md:grid-cols-2">
                    <Block title="Adapter state">
                      <JsonValue value={l().state} class="bg-surface-2 p-2.5" />
                    </Block>
                    <Block title="Last applied options">
                      <JsonValue value={l().last_options} class="bg-surface-2 p-2.5" />
                    </Block>
                    <Block title="Wanted options">
                      <JsonValue value={l().desired_options} class="bg-surface-2 p-2.5" />
                    </Block>
                  </div>
                </div>
              </>
            )}
          </Show>
        )}
      </DialogContent>
    </Dialog>
  );
}

// ---- Adopt dialog ----------------------------------------------------------

export const adoptDialog = createDialogController<AdminUser>();

export function AdoptDialog(props: {
  services: AdminService[] | undefined;
  onAdopted: (sub: string, link: AdminLink) => void;
}) {
  return (
    <Dialog controller={adoptDialog}>
      <DialogBackdrop class="dialog-backdrop" />
      <DialogContent<AdminUser> class="dialog">
        {(state) => (
          <Show when={state.payload}>
            {(u) => (
              <AdoptForm
                user={u()}
                services={props.services}
                onAdopted={(link) => {
                  props.onAdopted(u().sub, link);
                  adoptDialog.close();
                }}
              />
            )}
          </Show>
        )}
      </DialogContent>
    </Dialog>
  );
}

interface AdoptErrors {
  service?: string;
  external_id?: string;
  state?: string;
}

function AdoptForm(props: {
  user: AdminUser;
  services: AdminService[] | undefined;
  onAdopted: (link: AdminLink) => void;
}) {
  const [service, setService] = createSignal<string | null>(null);
  const [externalId, setExternalId] = createSignal("");
  const [stateText, setStateText] = createSignal("");
  const [errors, setErrors] = createSignal<AdoptErrors>({});
  const [formError, setFormError] = createSignal<{ message: string; audit?: number } | null>(null);
  const [submitting, setSubmitting] = createSignal(false);
  let inFlight = false; // plain flag: signal reads lag writes until flush

  const choices = () => {
    const taken = new Set(props.user.links.map((l) => l.service_id));
    return (props.services ?? [])
      .filter((s) => !taken.has(s.id))
      .map((s) => ({ value: s.id, label: s.name, disabled: !!s.load_error }));
  };

  const submit = async (e: SubmitEvent) => {
    e.preventDefault();
    if (inFlight) return;
    const errs: AdoptErrors = {};
    if (!service()) errs.service = "Choose the service the account lives in.";
    if (!externalId().trim()) errs.external_id = "Enter the account's identifier in that app.";
    let stateObj: Record<string, unknown> | undefined;
    if (stateText().trim()) {
      try {
        const parsed: unknown = JSON.parse(stateText());
        if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed))
          errs.state = 'Adapter state must be a JSON object, like {"user_id": 42}.';
        else stateObj = parsed as Record<string, unknown>;
      } catch (err) {
        errs.state = `That isn't valid JSON: ${err instanceof Error ? err.message : "parse error"}.`;
      }
    }
    setErrors(errs);
    setFormError(null);
    if (Object.keys(errs).length) return;
    inFlight = true;
    setSubmitting(true);
    try {
      const r = await api.admin.adopt(props.user.sub, service()!, {
        external_id: externalId().trim(),
        ...(stateObj ? { state: stateObj } : {}),
      });
      if (r.link) props.onAdopted(r.link);
      notify.success(r.message ?? `Linked ${props.user.username} to the existing account`);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) return;
      setFormError({
        message: err instanceof Error ? err.message : "Adopt failed.",
        audit: err instanceof ApiError ? err.auditId : undefined,
      });
    } finally {
      inFlight = false;
      setSubmitting(false);
    }
  };

  return (
    <>
      <DialogTitle class="dialog-title">Adopt an existing account for {props.user.username}</DialogTitle>
      <DialogDescription class="dialog-desc">
        Links an account that already exists in an app to this identity. bridgerr doesn't
        register a new account, and it never adopts accounts on its own: this is always an
        administrator's decision.
      </DialogDescription>
      <form class="mt-4 grid gap-4" novalidate onSubmit={submit}>
        <Show when={formError()}>
          {(fe) => (
            <div class="callout flex gap-2" data-tone="danger" role="alert">
              <IconAlert class="mt-0.5 size-4 flex-none text-danger" />
              <div>
                <p class="m-0 font-semibold">Couldn't adopt the account</p>
                <p class="m-0">
                  {fe().message}
                  <Show when={fe().audit}>
                    {(id) => <span class="text-ink-3"> Audit #{id()}.</span>}
                  </Show>
                </p>
              </div>
            </div>
          )}
        </Show>
        <Field invalid={!!errors().service} disabled={submitting()}>
          <FieldLabel class="field-label">Service</FieldLabel>
          <Select
            value={service()}
            onValueChange={(v) => {
              setService(typeof v === "string" ? v : null);
              setErrors((x) => ({ ...x, service: undefined }));
            }}
            items={choices()}
            required
          >
            <SelectTrigger class="field-input flex items-center justify-between gap-2 text-start">
              <SelectValue placeholder="Choose a service" class="truncate data-placeholder:text-ink-3" />
              <IconChevronDown class="size-4 flex-none text-ink-3" />
            </SelectTrigger>
            <SelectContent class="popup min-w-(--anchor-width)">
              <For each={choices()}>
                {(c) => (
                  <SelectItem value={c.value} disabled={c.disabled} class="popup-item">
                    <span class="flex-1">
                      {c.label}
                      <Show when={c.disabled}>
                        <span class="text-ink-3"> (script failed to load)</span>
                      </Show>
                    </span>
                    <SelectItemIndicator>
                      <IconCheck />
                    </SelectItemIndicator>
                  </SelectItem>
                )}
              </For>
            </SelectContent>
          </Select>
          <Show when={props.services && choices().length === 0}>
            <FieldDescription class="field-desc">
              {props.user.username} already has a link in every service.
            </FieldDescription>
          </Show>
          <Show when={errors().service}>
            <FieldError class="field-error" match={true}>
              {errors().service}
            </FieldError>
          </Show>
        </Field>
        <Field invalid={!!errors().external_id} disabled={submitting()}>
          <FieldLabel class="field-label">Account identifier</FieldLabel>
          <Input
            class="field-input mono"
            value={externalId()}
            onValueChange={(v) => {
              setExternalId(v);
              setErrors((x) => ({ ...x, external_id: undefined }));
            }}
            required
            autocomplete="off"
            spellcheck={false}
            placeholder="e.g. alice or 1042"
          />
          <FieldDescription class="field-desc">
            The account's external ID in the app: a username, numeric ID or UUID, whatever the
            adapter uses. bridgerr checks that it exists when the adapter supports it.
          </FieldDescription>
          <Show when={errors().external_id}>
            <FieldError class="field-error" match={true}>
              {errors().external_id}
            </FieldError>
          </Show>
        </Field>
        <Field invalid={!!errors().state} disabled={submitting()}>
          <FieldLabel class="field-label">
            Adapter state <span class="ms-1 font-normal text-ink-3">optional</span>
          </FieldLabel>
          <Textarea
            class="field-input mono"
            value={stateText()}
            onValueChange={(v) => {
              setStateText(v);
              setErrors((x) => ({ ...x, state: undefined }));
            }}
            placeholder={'{ "user_id": 1042 }'}
            spellcheck={false}
            rows={3}
          />
          <FieldDescription class="field-desc">
            A JSON object the adapter keeps for this account. Leave empty unless the service's
            script documents what it needs.
          </FieldDescription>
          <Show when={errors().state}>
            <FieldError class="field-error" match={true}>
              {errors().state}
            </FieldError>
          </Show>
        </Field>
        <div class="mt-1 flex flex-wrap justify-end gap-2">
          <DialogClose class="btn" disabled={submitting()}>
            Cancel
          </DialogClose>
          <button
            type="submit"
            class="btn"
            data-variant="primary"
            aria-disabled={submitting() ? "true" : undefined}
          >
            <Show when={submitting()}>
              <span class="spinner" aria-hidden="true" />
            </Show>
            {submitting() ? "Adopting…" : "Adopt account"}
          </button>
        </div>
      </form>
    </>
  );
}

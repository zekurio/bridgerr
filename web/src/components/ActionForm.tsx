// A custom action with inputs: a dialog with a generated form, client-side
// validation, and the server's 400 invalid_input message shown inline.
import type { JSX } from "@solidjs/web";
import { Checkbox, CheckboxIndicator } from "@ui-sdk/solid/checkbox";
import {
  Dialog,
  DialogBackdrop,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogTitle,
  DialogTrigger,
} from "@ui-sdk/solid/dialog";
import { Field, FieldDescription, FieldError, FieldLabel } from "@ui-sdk/solid/field";
import { Input } from "@ui-sdk/solid/input";
import {
  PasswordInput,
  PasswordInputControl,
  PasswordInputToggle,
} from "@ui-sdk/solid/password-input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectItemIndicator,
  SelectTrigger,
  SelectValue,
} from "@ui-sdk/solid/select";
import { Textarea } from "@ui-sdk/solid/textarea";
import { createSignal, flush, For, Match, Show, Switch } from "solid-js";
import { ApiError, errorMessage } from "../api/client";
import type { ActionDef, ActionInputValue, InputField } from "../api/types";
import { AuditRef } from "./AuditRef";
import { IconAlert, IconCheck, IconChevronDown, IconEye, IconEyeOff } from "./icons";

type Draft = Record<string, string | boolean | null>;

function initialDraft(fields: InputField[]): Draft {
  const d: Draft = {};
  for (const f of fields) {
    const def = f.default;
    if (f.type === "checkbox") d[f.name] = def === true;
    else if (f.type === "select") d[f.name] = def === null || def === undefined ? null : String(def);
    else d[f.name] = def === null || def === undefined ? "" : String(def);
  }
  return d;
}

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function validate(f: InputField, raw: string | boolean | null): string | null {
  const label = f.label;
  if (f.type === "checkbox") {
    if (f.required && raw !== true) return `${label} must be checked.`;
    return null;
  }
  if (f.type === "select") {
    if (f.required && (raw === null || raw === "")) return `Choose a value for ${label}.`;
    if (raw && f.options && !f.options.some((o) => o.value === raw))
      return `${label} has an unknown value.`;
    return null;
  }
  const s = typeof raw === "string" ? raw : "";
  if (s === "") return f.required ? `${label} is required.` : null;
  if (f.type === "number") {
    const n = Number(s);
    if (!Number.isFinite(n)) return `${label} must be a number.`;
    if (f.min !== null && n < f.min) return `${label} must be at least ${f.min}.`;
    if (f.max !== null && n > f.max) return `${label} must be at most ${f.max}.`;
    return null;
  }
  const len = [...s].length;
  if (f.min_length !== null && len < f.min_length)
    return `${label} must be at least ${f.min_length} characters.`;
  if (f.max_length !== null && len > f.max_length)
    return `${label} must be at most ${f.max_length} characters.`;
  if (f.type === "email" && !EMAIL_RE.test(s)) return `${label} must be an email address.`;
  if (f.pattern) {
    let re: RegExp | null = null;
    try {
      re = new RegExp(`^(?:${f.pattern})$`, "u");
    } catch {
      re = null; // an invalid pattern is the server's problem; it validates again
    }
    const shape = f.description ?? f.placeholder;
    if (re && !re.test(s))
      return shape ? `${label} doesn't have the right form: ${shape}` : `${label} doesn't have the right form.`;
  }
  return null;
}

function toInput(fields: InputField[], draft: Draft): Record<string, ActionInputValue> {
  const out: Record<string, ActionInputValue> = {};
  for (const f of fields) {
    const v = draft[f.name] ?? null;
    if (f.type === "checkbox") out[f.name] = v === true;
    else if (f.type === "number") out[f.name] = v === "" || v === null ? null : Number(v);
    else if (f.type === "select") out[f.name] = v === "" ? null : v;
    else out[f.name] = v === "" ? null : (v as string);
  }
  return out;
}

/** The rules for a field in words, without what its description says already. */
function hint(f: InputField): string | null {
  const parts: string[] = [];
  const said = (n: number | null) => n === null || !!f.description?.includes(String(n));
  if (f.min !== null || f.max !== null ? said(f.min) && said(f.max) : said(f.min_length) && said(f.max_length))
    return null;
  if (f.type === "number") {
    if (f.min !== null && f.max !== null) parts.push(`Between ${f.min} and ${f.max}.`);
    else if (f.min !== null) parts.push(`At least ${f.min}.`);
    else if (f.max !== null) parts.push(`At most ${f.max}.`);
  } else if (f.type !== "checkbox" && f.type !== "select") {
    if (f.min_length !== null && f.max_length !== null)
      parts.push(`${f.min_length} to ${f.max_length} characters.`);
    else if (f.min_length !== null) parts.push(`At least ${f.min_length} characters.`);
    else if (f.max_length !== null) parts.push(`Up to ${f.max_length} characters.`);
  }
  return parts.length ? parts.join(" ") : null;
}

export interface ActionFormProps {
  serviceName: string;
  action: ActionDef;
  disabled: boolean;
  /**
   * Runs the action. Resolving closes the dialog; a rejection keeps it open with what the
   * person typed and shows the message. Only the end of the session closes it.
   */
  onRun: (input: Record<string, ActionInputValue>) => Promise<unknown>;
  /** Rendered trigger content (the button label). */
  children: JSX.Element;
  triggerVariant: string | undefined;
  triggerSize?: string;
}

export function ActionForm(props: ActionFormProps) {
  const [open, setOpen] = createSignal(false);
  const [draft, setDraft] = createSignal<Draft>({});
  const [errors, setErrors] = createSignal<Record<string, string>>({});
  const [formError, setFormError] = createSignal<{ message: string; auditId?: number } | null>(null);
  const [submitting, setSubmitting] = createSignal(false);
  let inFlight = false; // plain flag: signal reads lag writes until flush
  let problem: HTMLDivElement | undefined;

  const setValue = (name: string, value: string | boolean | null) => {
    if (inFlight) return;
    setDraft((d) => ({ ...d, [name]: value }));
    setErrors((e) => {
      if (!(name in e)) return e;
      const next = { ...e };
      delete next[name];
      return next;
    });
  };

  const submit = async (e: SubmitEvent) => {
    e.preventDefault();
    if (inFlight) return;
    const fields = props.action.inputs;
    const d = draft();
    const errs: Record<string, string> = {};
    for (const f of fields) {
      const msg = validate(f, d[f.name] ?? null);
      if (msg) errs[f.name] = msg;
    }
    setErrors(errs);
    setFormError(null);
    const form = e.currentTarget as HTMLFormElement;
    const focusField = (f: InputField) => {
      flush();
      form
        .querySelector<HTMLElement>(`[data-field="${CSS.escape(f.name)}"] :is(input,textarea,button)`)
        ?.focus();
    };
    const firstBad = fields.find((f) => errs[f.name]);
    if (firstBad) return focusField(firstBad);
    inFlight = true;
    setSubmitting(true);
    try {
      await props.onRun(toInput(fields, d));
      setOpen(false);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setOpen(false);
        return;
      }
      const message = errorMessage(err);
      // The message about a field names it.
      const lower = message.toLowerCase();
      const hit =
        err instanceof ApiError && err.code === "invalid_input"
          ? fields.find((f) => lower.includes(f.name.toLowerCase()) || lower.includes(f.label.toLowerCase()))
          : undefined;
      if (hit) {
        setErrors({ [hit.name]: message });
        focusField(hit);
      } else {
        setFormError({ message, auditId: err instanceof ApiError ? err.auditId : undefined });
        flush();
        problem?.focus();
      }
    } finally {
      inFlight = false;
      setSubmitting(false);
    }
  };

  return (
    <Dialog
      open={open()}
      dismissible={!submitting()}
      onOpenChange={(next, details) => {
        if (!next && inFlight) {
          details.cancel();
          return;
        }
        if (next) {
          setDraft(initialDraft(props.action.inputs));
          setErrors({});
          setFormError(null);
        }
        setOpen(next);
      }}
      onOpenChangeComplete={(isOpen) => {
        // Drop typed values (they may include passwords) once the dialog is gone.
        if (!isOpen) setDraft({});
      }}
    >
      <DialogTrigger
        class="btn"
        data-variant={props.triggerVariant}
        data-size={props.triggerSize}
        disabled={props.disabled}
      >
        {props.children}
      </DialogTrigger>
      <DialogBackdrop class="dialog-backdrop" />
      <DialogContent class="dialog">
        <DialogTitle class="dialog-title">{props.action.label}</DialogTitle>
        <DialogDescription class="dialog-desc">
          {props.action.description ?? `Runs on your ${props.serviceName} account.`}
        </DialogDescription>
        <form class="mt-4 grid gap-4" novalidate aria-busy={submitting() ? "true" : undefined} onSubmit={submit}>
          <Show when={formError()}>
            {(error) => (
              <div
                ref={(el) => (problem = el)}
                tabindex={-1}
                class="callout flex gap-2"
                data-tone="danger"
                role="alert"
              >
                <IconAlert class="mt-0.5 size-4 flex-none text-danger" />
                <span>
                  {error().message}
                  <Show when={error().auditId}>
                    {(id) => (
                      <>
                        {" "}
                        (Reference: <AuditRef id={id()} />)
                      </>
                    )}
                  </Show>
                </span>
              </div>
            )}
          </Show>
          <For each={props.action.inputs}>
            {(f) => (
              <FormField
                field={f}
                value={draft()[f.name] ?? null}
                error={errors()[f.name]}
                readonly={submitting()}
                onChange={(v) => setValue(f.name, v)}
              />
            )}
          </For>
          <Show when={props.action.confirm}>
            {(text) => (
              <p
                class="callout m-0"
                data-tone={props.action.dangerous ? "danger" : "warn"}
                id={`confirm-${props.action.id}`}
              >
                {text()}
              </p>
            )}
          </Show>
          <div class="dialog-actions">
            <DialogClose class="btn" disabled={submitting()}>
              Cancel
            </DialogClose>
            <button
              type="submit"
              class="btn"
              data-variant={props.action.dangerous ? "danger" : "primary"}
              aria-disabled={submitting() ? "true" : undefined}
              aria-describedby={props.action.confirm ? `confirm-${props.action.id}` : undefined}
            >
              <Show when={submitting()}>
                <span class="spinner" aria-hidden="true" />
              </Show>
              {submitting() ? "Running…" : props.action.label}
            </button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function FormField(props: {
  field: InputField;
  value: string | boolean | null;
  error: string | undefined;
  /** While the action runs. A disabled field would lose the focus. */
  readonly: boolean;
  onChange: (v: string | boolean | null) => void;
}) {
  const f = () => props.field;
  const describe = () => hint(props.field);
  return (
    <Field
      name={props.field.name}
      invalid={props.error ? true : false}
      data-field={props.field.name}
    >
      <Switch>
        <Match when={f().type === "checkbox"}>
          <div class="flex items-start gap-2.5">
            <Checkbox
              class="checkbox mt-0.5"
              checked={props.value === true}
              required={props.field.required}
              onCheckedChange={(c) => props.onChange(c === true)}
            >
              <CheckboxIndicator>
                <IconCheck />
              </CheckboxIndicator>
            </Checkbox>
            <FieldLabel class="font-semibold">{props.field.label}</FieldLabel>
          </div>
        </Match>
        <Match when={true}>
          <FieldLabel class="field-label">
            {props.field.label}
            <Show when={!props.field.required}>
              {" "}
              <span class="font-normal text-ink-3">optional</span>
            </Show>
          </FieldLabel>
        </Match>
      </Switch>

      <Switch>
        <Match when={f().type === "select"}>
          <Select
            value={typeof props.value === "string" ? props.value : null}
            onValueChange={(v) => props.onChange(typeof v === "string" ? v : null)}
            items={props.field.options ?? []}
            required={props.field.required}
          >
            <SelectTrigger class="field-input flex items-center justify-between gap-2 text-start">
              <SelectValue
                placeholder={props.field.placeholder ?? "Choose…"}
                class="truncate data-placeholder:text-ink-3"
              />
              <IconChevronDown class="size-4 flex-none text-ink-3" />
            </SelectTrigger>
            <SelectContent class="popup min-w-(--anchor-width)">
              <For each={props.field.options ?? []}>
                {(o) => (
                  <SelectItem value={o.value} class="popup-item">
                    <span class="flex-1">{o.label}</span>
                    <SelectItemIndicator>
                      <IconCheck />
                    </SelectItemIndicator>
                  </SelectItem>
                )}
              </For>
            </SelectContent>
          </Select>
        </Match>
        <Match when={f().type === "password"}>
          <PasswordInput
            value={typeof props.value === "string" ? props.value : ""}
            onValueChange={(v) => props.onChange(v)}
            required={props.field.required}
            readOnly={props.readonly}
            autoComplete="off"
            class="relative"
          >
            <PasswordInputControl
              class="field-input pe-10"
              placeholder={props.field.placeholder ?? undefined}
              minlength={props.field.min_length ?? undefined}
              maxlength={props.field.max_length ?? undefined}
            />
            <PasswordInputToggle
              class="btn absolute inset-y-0 end-0 my-auto me-0.5"
              data-variant="ghost"
              data-size="icon"
              aria-label={`Show ${props.field.label}`}
            >
              {(state) => (state.visible ? <IconEyeOff /> : <IconEye />)}
            </PasswordInputToggle>
          </PasswordInput>
        </Match>
        <Match when={f().type === "textarea"}>
          <Textarea
            class="field-input"
            value={typeof props.value === "string" ? props.value : ""}
            onValueChange={(v) => props.onChange(v)}
            required={props.field.required}
            placeholder={props.field.placeholder ?? undefined}
            maxlength={props.field.max_length ?? undefined}
            readonly={props.readonly}
            autoResize
          />
        </Match>
        <Match when={f().type !== "checkbox"}>
          <Input
            class="field-input"
            type={f().type === "number" ? "number" : f().type === "email" ? "email" : "text"}
            inputmode={f().type === "number" ? "decimal" : undefined}
            value={typeof props.value === "string" ? props.value : ""}
            onValueChange={(v) => props.onChange(v)}
            required={props.field.required}
            placeholder={props.field.placeholder ?? undefined}
            min={props.field.min ?? undefined}
            max={props.field.max ?? undefined}
            maxlength={props.field.max_length ?? undefined}
            readonly={props.readonly}
            autocomplete="off"
          />
        </Match>
      </Switch>

      <Show when={props.field.description || describe()}>
        <FieldDescription class="field-desc">
          {[props.field.description, describe()].filter(Boolean).join(" ")}
        </FieldDescription>
      </Show>
      <Show when={props.error}>
        <FieldError class="field-error" match={true}>
          {props.error}
        </FieldError>
      </Show>
    </Field>
  );
}

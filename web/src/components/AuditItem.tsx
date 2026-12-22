import { Collapsible, CollapsiblePanel, CollapsibleTrigger } from "@ui-sdk/solid/collapsible";
import { createSignal, For, Show } from "solid-js";
import type { AdminService, AuditEntry } from "../api/types";
import {
  auditCause,
  auditHref,
  auditPerson,
  auditSentence,
  auditSummary,
  repeatsFailures,
  repeatsSentence,
} from "../lib/audit";
import { linkClick } from "../lib/router";
import { absoluteTime, clockTime, duration, shortTime } from "../lib/time";
import { AuditRef } from "./AuditRef";
import { IconChevron } from "./icons";
import { StatusGlyph } from "./Mark";
import { SentenceText } from "./SentenceText";
import { Trace } from "./Trace";
import { Mono } from "./ui";

/** The element to scroll to or focus for an entry. */
export const auditItemId = (id: number) => `audit-${id}`;
/** The same for a row of several entries, named after the newest. */
export const auditRowId = (row: readonly AuditEntry[]) => `audit-row-${row[0]?.id}`;

/** One audit entry: a sentence that opens to the message and the script's log. */
export function AuditItem(props: {
  entry: AuditEntry;
  services: readonly AdminService[];
  /** Show the date too, where no heading names the day. */
  dated?: boolean;
  startOpen?: boolean;
  onOpenChange?: (open: boolean) => void;
}) {
  const e = () => props.entry;
  const [open, setOpen] = createSignal(() => props.startOpen ?? false);
  const summary = () => auditSummary(e());
  const service = () => props.services.find((s) => s.id === e().service_id);

  return (
    <li data-outcome={e().outcome}>
      <Collapsible
        open={open()}
        onOpenChange={(next) => {
          setOpen(next);
          props.onOpenChange?.(next);
        }}
      >
        <CollapsibleTrigger
          id={auditItemId(e().id)}
          class="log-row"
          data-dated={props.dated ? "" : undefined}
        >
          <IconChevron />
          <time datetime={e().ts} title={absoluteTime(e().ts)} class="tnum">
            {props.dated ? shortTime(e().ts) : clockTime(e().ts)}
          </time>
          <span class="log-text wrap-anywhere">
            <SentenceText of={auditSentence(e(), props.services)} />
            {/* The open entry shows the whole message below. */}
            <Show when={!open() && summary()}>
              <span class="block text-ink-2">{summary()}</span>
            </Show>
          </span>
          <Outcome entry={e()} />
        </CollapsibleTrigger>
        <CollapsiblePanel class="log-body">
          <Show when={e().message}>
            {/* A failed entry is tinted already. */}
            <div class={{ callout: e().outcome !== "error" }}>
              <Trace text={e().message} label={`Message of entry ${e().id}`} />
            </div>
          </Show>
          <Show when={e().logs.length > 0}>
            <h4 class="m-0 mt-4 mb-1">Script log</h4>
            <ol class="mono m-0 list-none p-0">
              <For each={e().logs}>
                {(l) => (
                  <li class="flex gap-3 py-0.5">
                    <span class={["w-10 flex-none", l.level === "warn" ? "font-bold" : "text-ink-2"]}>
                      {l.level}
                    </span>
                    <span class="min-w-0 wrap-anywhere whitespace-pre-wrap">{l.msg}</span>
                  </li>
                )}
              </For>
            </ol>
          </Show>
          <dl class={["kv", { "mt-4": !!e().message || e().logs.length > 0 }]}>
            <dt>Started by</dt>
            <dd>{auditCause(e())}</dd>
            <dt>Time</dt>
            <dd>{absoluteTime(e().ts)}</dd>
            <Show when={e().duration_ms > 0}>
              <dt>Took</dt>
              <dd>{duration(e().duration_ms)}</dd>
            </Show>
            <Show when={e().user_sub}>
              <dt>Person</dt>
              <dd>
                <a class="link" href={`/admin/people/${encodeURIComponent(e().user_sub)}`} onClick={linkClick}>
                  {auditPerson(e())}
                </a>
                ,{" "}
                <a class="link" href={auditHref({ user: e().user_sub })} onClick={linkClick}>
                  entries about them
                </a>
              </dd>
            </Show>
            <Show when={e().service_id}>
              <dt>Service</dt>
              <dd>
                {/* A service that left the configuration has no page, but keeps its entries. */}
                <Show when={service()} fallback={<Mono>{e().service_id}</Mono>}>
                  {(s) => (
                    <a class="link" href={`/admin/services/${encodeURIComponent(s().id)}`} onClick={linkClick}>
                      {s().name}
                    </a>
                  )}
                </Show>
                ,{" "}
                <a class="link" href={auditHref({ service: e().service_id })} onClick={linkClick}>
                  its entries
                </a>
              </dd>
            </Show>
            <dt>Event</dt>
            <dd>
              <Mono>{e().event}</Mono>
            </dd>
            <dt>Entry</dt>
            <dd>
              <AuditRef id={e().id} />
            </dd>
          </dl>
        </CollapsiblePanel>
      </Collapsible>
    </li>
  );
}

/** What somebody did several times in a row, as one row that opens to each of them. */
export function RepeatsItem(props: {
  /** Newest first, two or more. */
  row: readonly AuditEntry[];
  services: readonly AdminService[];
  startOpen: boolean;
  onOpenChange: (open: boolean) => void;
  isEntryOpen: (id: number) => boolean;
  onEntryOpenChange: (id: number, open: boolean) => void;
}) {
  const [open, setOpen] = createSignal(() => props.startOpen);
  const newest = () => props.row[0]!;
  const since = () => {
    const first = clockTime(props.row.at(-1)!.ts);
    return first === clockTime(newest().ts) ? "" : ` since ${first}`;
  };
  const failures = () => repeatsFailures(props.row);
  const failed = () => props.row.filter((e) => e.outcome === "error").length;
  return (
    <li>
      <Collapsible
        open={open()}
        onOpenChange={(next) => {
          setOpen(next);
          props.onOpenChange(next);
        }}
      >
        <CollapsibleTrigger id={auditRowId(props.row)} class="log-row">
          <IconChevron />
          <time datetime={newest().ts} title={absoluteTime(newest().ts)} class="tnum">
            {clockTime(newest().ts)}
          </time>
          <span class="log-text wrap-anywhere">
            <SentenceText of={repeatsSentence(props.row)} />
            {since()}
            <Show when={!open()}>
              <For each={failures()}>
                {(text) => <span class="block text-ink-2">{text}</span>}
              </For>
            </Show>
          </span>
          <Show when={failed() > 0}>
            <span class="log-outcome">
              <span class="status" data-status="error">
                <StatusGlyph status="error" /> {failed()} failed
              </span>
            </span>
          </Show>
        </CollapsibleTrigger>
        <CollapsiblePanel class="log-body">
          <ol class="log">
            <For each={props.row} keyed={(e) => e.id}>
              {(e) => (
                <AuditItem
                  entry={e()}
                  services={props.services}
                  startOpen={props.isEntryOpen(e().id)}
                  onOpenChange={(isOpen) => props.onEntryOpenChange(e().id, isOpen)}
                />
              )}
            </For>
          </ol>
        </CollapsiblePanel>
      </Collapsible>
    </li>
  );
}

/** What works is quiet: only a failed or skipped entry carries a mark. */
function Outcome(props: { entry: AuditEntry }) {
  const e = () => props.entry;
  // Sign-ins and bookkeeping run no hook, so there is nothing to time.
  const took = () => (e().duration_ms > 0 ? duration(e().duration_ms) : "");
  return (
    <span class="log-outcome" data-outcome={e().outcome}>
      <Show when={e().outcome === "error"}>
        <span class="status" data-status="error">
          <StatusGlyph status="error" /> Failed
        </span>
      </Show>
      <Show when={e().outcome === "skipped"}>
        <span class="status" data-status="out_of_sync">
          <StatusGlyph status="out_of_sync" /> Skipped
        </span>
      </Show>
      <Show when={took()}>
        <span class="tnum">{took()}</span>
      </Show>
    </span>
  );
}

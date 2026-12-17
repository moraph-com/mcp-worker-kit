/**
 * @file Argument completions (MCP 2025-11-25 server/utilities/completion): suggestions for a prompt argument or a
 * resource template variable while the person types, the way an IDE suggests names.
 *
 * A prompt argument gets them by having a `complete` function (`PromptArgument.complete`), and a template variable by
 * an entry in `ResourceTemplate.complete`. `completion/complete` in `mcp.ts` checks that the caller may see the prompt
 * or template, then calls it. Completions are asked for on every keystroke, so they aren't recorded in the audit trail;
 * suggest only what the caller could read anyway, scoped to `c.user` like any query.
 */
import type { ToolContext } from './tools/types.ts';

/**
 * Suggests values for one argument or variable.
 *
 * @param value - What the person has typed so far, at most `MAX_COMPLETION_INPUT` characters.
 * @param context - Arguments or variables already filled in, so a suggestion can depend on them.
 * @returns Suggestions, best first. Only the first `MAX_COMPLETIONS` are sent; the client is told there are more.
 */
export type Completer = (c: ToolContext, value: string, context: Record<string, string>) => Promise<string[]>;

/** The most suggestions one answer carries (MCP: "maximum 100 items"). */
export const MAX_COMPLETIONS = 100;
/** The longest typed value accepted, the same limit as a prompt argument. */
export const MAX_COMPLETION_INPUT = 1000;

/** A completer for a fixed list: the entries that start with what was typed, ignoring case. */
export const fromList =
  (values: string[]): Completer =>
  async (_c, value) =>
    values.filter((v) => v.toLowerCase().startsWith(value.toLowerCase()));

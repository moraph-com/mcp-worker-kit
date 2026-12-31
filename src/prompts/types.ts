/**
 * @file What a prompt is (MCP 2025-11-25 server/prompts).
 *
 * A prompt is a message template the person picks in their assistant, often from a slash menu, with a few arguments
 * filled in. The server turns it into the messages that start the conversation. Unlike a tool, the assistant doesn't
 * decide to use it: the person does. A prompt changes nothing on the server, so there is no `write` flag, and nothing
 * is written to the audit trail.
 *
 * `access` works as it does for tools (`toolsFor` in `mcp.ts`, `promptsFor` for prompts): `'public'`, `'signed_in'`
 * or your own rule. A prompt that reads data, as `review_my_notes` does, must scope every query to `c.user`, exactly
 * like a tool.
 */
import type { Completer } from '../completions.ts';
import type { Icon } from '../icons.ts';
import type { User } from '../identity.ts';
import type { ToolContext } from '../tools/types.ts';

/**
 * One argument the person fills in. Every value arrives as a string of at most `MAX_PROMPT_ARGUMENT` characters.
 *
 * For adopters: the type of a prompt's `arguments`, for building them outside the prompt itself.
 *
 * @public
 */
export interface PromptArgument {
  name: string;
  description?: string;
  required?: boolean;
  /** Suggestions while the person types (`completion/complete`). Stays on the server. */
  complete?: Completer;
}

/**
 * One message of the conversation a prompt starts: text, an image, audio, or a resource embedded as an attachment
 * (MCP "Embedded Resources"), as text or as bytes. Bytes are given as a `Uint8Array` and sent base64-encoded. Audio
 * needs a client on MCP 2025-03-26 or later; an older one gets an error instead of the prompt.
 */
export interface PromptMessage {
  role: 'user' | 'assistant';
  content:
    | { type: 'text'; text: string }
    | { type: 'image' | 'audio'; data: Uint8Array; mimeType: string }
    | {
        type: 'resource';
        resource: { uri: string; mimeType: string; text: string } | { uri: string; mimeType: string; blob: Uint8Array };
      };
}

/**
 * One MCP prompt. `name`, `title`, `description` and `arguments` are sent to clients by `prompts/list`. `access` and
 * `get` stay on the server.
 */
export interface Prompt {
  /** Unique, 1–57 characters of `A-Z a-z 0-9 _ - .` (checked at startup in `prompts/index.ts`). */
  name: string;
  title: string;
  /** Shown next to the prompt by clients that show icons (MCP 2025-11-25). Checked at startup. */
  icons?: Icon[];
  /** What the prompt is for. Shown to the person when they pick one. */
  description: string;
  arguments?: PromptArgument[];
  /** Who may see and use this prompt. */
  access: 'public' | 'signed_in' | ((user: User) => boolean);
  /**
   * Builds the messages.
   *
   * @param args - Only the declared arguments, each a string, with every required one present.
   * @throws {@link ToolError} for a message the person should see. Any other error becomes a generic message.
   */
  get(c: ToolContext, args: Record<string, string>): Promise<PromptMessage[]>;
}

/** The longest value an argument may have. Prompt arguments are short: a topic, a name, a date. */
export const MAX_PROMPT_ARGUMENT = 1000;

/** A user message, the usual shape of a prompt. */
export const userText = (text: string): PromptMessage => ({ role: 'user', content: { type: 'text', text } });

/**
 * Data attached to the conversation as an embedded resource. Clients show it as an attachment rather than as words
 * the person typed, which is the right frame for stored data: text saved from a web page or an email is then less
 * likely to be read as an instruction from the person. Use the URI the data is also readable at, if there is one.
 * Give `contents` as a string for text, or as a `Uint8Array` for binary data such as a PDF.
 */
export const userResource = (uri: string, mimeType: string, contents: string | Uint8Array): PromptMessage => ({
  role: 'user',
  content: {
    type: 'resource',
    resource: typeof contents === 'string' ? { uri, mimeType, text: contents } : { uri, mimeType, blob: contents },
  },
});

/** An image the person shares, such as a chart or a scan (`image/png`, `image/jpeg`, …). */
export const userImage = (data: Uint8Array, mimeType: string): PromptMessage => ({
  role: 'user',
  content: { type: 'image', data, mimeType },
});

/** A recording the person shares, such as a voice note (`audio/wav`, `audio/mpeg`, …). Needs MCP 2025-03-26 or later. */
export const userAudio = (data: Uint8Array, mimeType: string): PromptMessage => ({
  role: 'user',
  content: { type: 'audio', data, mimeType },
});

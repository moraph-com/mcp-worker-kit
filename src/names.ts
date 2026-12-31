/**
 * @file The name rule shared by tools, prompts, resources and prompt arguments, and the audit trail's limit beside it.
 */

/** MCP 2025-11-25 "Tool Names": 1–128 characters, case-sensitive, from this set. Prompts and resources use it too. */
export const MCP_NAME = /^[A-Za-z0-9_.-]{1,128}$/;

/**
 * The audit trail's `tool_calls.tool` column holds this many characters. Every label written there (a tool's name,
 * `prompt:<name>`, `resource:<name>`) must fit, or two names that share their first 64 characters share one record.
 */
export const AUDIT_LABEL_MAX = 64;
